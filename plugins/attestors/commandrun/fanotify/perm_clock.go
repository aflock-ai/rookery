// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fanotify

import (
	"slices"
	"sync"
	"time"
)

// permClock measures how long openers wait on the handler: from the read(2)
// that returned a permission event to the write(2) of its response. The
// opener sleeps in fanotify_get_response for all of it, so it is on the
// build's critical path. Time an event spent queued in the kernel before the
// read is not seen: fanotify metadata carries no timestamp.
//
// wall is the time at least one permission event was outstanding: the exact
// union of the [read, response] intervals, which is what a parallel build
// loses. sum is the plain per-event total.
//
// Workers read the clock before they take the lock, so a response can be
// recorded after a later event has begun, and responses arrive in any order.
// An outstanding-count interval is therefore not exact (Codex review of
// #16931: begin(0), begin(20), end(0,10), end(20,30) is 20 ms, not 30). The
// clock keeps the finished intervals instead and folds them into wall once
// nothing that is still open can overlap them: every event not yet answered
// was read at or after the earliest outstanding read (or, with none, the
// latest read begun), and the single reader reads in time order, so an
// interval that ends before that read is final.
// Memory is bounded by compacting every compactAt intervals.
type permClock struct {
	mu   sync.Mutex
	open []openRead // reads with events still unanswered, in read order
	last time.Time  // the latest read begun
	done []interval // answered, not yet folded into wall
	wall time.Duration
	sum  time.Duration
	hash time.Duration
	n    uint64
}

type openRead struct {
	at time.Time
	n  int
}

type interval struct{ from, to time.Time }

// compactAt bounds done between compactions.
const compactAt = 4096

// begin marks an event read at readAt outstanding. Called by the one reader,
// so readAt never goes backwards.
func (c *permClock) begin(readAt time.Time) {
	c.mu.Lock()
	if readAt.After(c.last) {
		c.last = readAt
	}
	if k := len(c.open); k > 0 && c.open[k-1].at.Equal(readAt) {
		c.open[k-1].n++
	} else {
		c.open = append(c.open, openRead{at: readAt, n: 1})
	}
	c.mu.Unlock()
}

// end records the response to an event read at readAt, written at now.
func (c *permClock) end(readAt, now time.Time) {
	c.mu.Lock()
	c.sum += now.Sub(readAt)
	c.n++
	for i := range c.open {
		if c.open[i].at.Equal(readAt) {
			c.open[i].n--
			break
		}
	}
	for len(c.open) > 0 && c.open[0].n <= 0 {
		c.open = c.open[1:]
	}
	if now.After(readAt) {
		c.done = append(c.done, interval{readAt, now})
	}
	if len(c.done) >= compactAt {
		c.compactLocked()
	}
	c.mu.Unlock()
}

// compactLocked merges done and folds into wall every merged interval that
// ends at or before the cutoff: the earliest outstanding read, or with nothing
// outstanding the latest read begun. A read the reader has taken but not yet
// begun is no earlier than that, so no interval still to come can reach back
// past the cutoff.
func (c *permClock) compactLocked() {
	merged := mergeIntervals(c.done)
	cutoff := c.last
	if len(c.open) > 0 {
		cutoff = c.open[0].at
	}
	keep := merged[:0]
	for _, iv := range merged {
		if !iv.to.After(cutoff) {
			c.wall += iv.to.Sub(iv.from)
			continue
		}
		keep = append(keep, iv)
	}
	c.done = append(c.done[:0], keep...)
}

// mergeIntervals sorts ivs by start and merges overlapping ones, in place.
func mergeIntervals(ivs []interval) []interval {
	slices.SortFunc(ivs, func(a, b interval) int { return a.from.Compare(b.from) })
	out := ivs[:0]
	for _, iv := range ivs {
		if k := len(out); k > 0 && !iv.from.After(out[k-1].to) {
			if iv.to.After(out[k-1].to) {
				out[k-1].to = iv.to
			}
			continue
		}
		out = append(out, iv)
	}
	return out
}

// addHash records time spent hashing a file while its opener waited.
func (c *permClock) addHash(d time.Duration) {
	c.mu.Lock()
	c.hash += d
	c.mu.Unlock()
}

// PermWait is what the clock measured.
type PermWait struct {
	Wall, Sum, Hash time.Duration
	Events          uint64
}

// snapshot is what was measured so far. Intervals not yet folded are counted
// by their union, without changing the clock.
func (c *permClock) snapshot() PermWait {
	c.mu.Lock()
	defer c.mu.Unlock()
	wall := c.wall
	for _, iv := range mergeIntervals(slices.Clone(c.done)) {
		wall += iv.to.Sub(iv.from)
	}
	return PermWait{Wall: wall, Sum: c.sum, Hash: c.hash, Events: c.n}
}
