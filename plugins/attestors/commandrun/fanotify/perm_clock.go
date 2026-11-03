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
// Every event is answered within the handler's budget, so what one slow event
// holds back is bounded; compaction backs off geometrically while it is held,
// so the work per response stays amortised O(log n) (Codex review of #16931).
type permClock struct {
	mu      sync.Mutex
	reads   []time.Time   // reads with events still unanswered, in read order
	pending map[int64]int // unanswered events per read, keyed by its UnixNano
	last    time.Time     // the latest read begun
	done    []interval    // answered, not yet folded into wall
	next    int           // compact when done reaches this
	wall    time.Duration
	sum     time.Duration
	hash    time.Duration
	n       uint64
	folds   int // compactions run, for tests
	// floor and ceil bound what wall counts to the build's run (windowStart,
	// windowEnd); zero means unbounded. A wait before the build started or
	// after it exited is cilock's setup or teardown, which the attach and
	// detach figures already time (Codex review of #16951).
	floor, ceil time.Time
}

type interval struct{ from, to time.Time }

// compactAt is the first compaction threshold; it doubles past what a
// compaction could not fold.
const compactAt = 4096

// begin marks an event read at readAt outstanding. Called by the one reader,
// so readAt never goes backwards.
func (c *permClock) begin(readAt time.Time) {
	c.mu.Lock()
	if readAt.After(c.last) {
		c.last = readAt
	}
	if c.pending == nil {
		c.pending = map[int64]int{}
	}
	k := readAt.UnixNano()
	if c.pending[k] == 0 {
		c.reads = append(c.reads, readAt)
	}
	c.pending[k]++
	c.mu.Unlock()
}

// end records the response to an event read at readAt, written at now.
func (c *permClock) end(readAt, now time.Time) {
	c.mu.Lock()
	c.sum += now.Sub(readAt)
	c.n++
	if k := readAt.UnixNano(); c.pending[k] > 1 {
		c.pending[k]--
	} else {
		delete(c.pending, k)
	}
	for len(c.reads) > 0 && c.pending[c.reads[0].UnixNano()] == 0 {
		c.reads = c.reads[1:]
	}
	from, to := readAt, now
	if !c.floor.IsZero() && from.Before(c.floor) {
		from = c.floor
	}
	if !c.ceil.IsZero() && to.After(c.ceil) {
		to = c.ceil
	}
	if to.After(from) {
		c.done = append(c.done, interval{from, to})
	}
	if c.next == 0 {
		c.next = compactAt
	}
	if len(c.done) >= c.next {
		c.compactLocked()
		c.next = max(compactAt, 2*len(c.done))
	}
	c.mu.Unlock()
}

// compactLocked merges done and folds into wall every merged interval that
// ends at or before the cutoff: the earliest outstanding read, or with nothing
// outstanding the latest read begun. A read the reader has taken but not yet
// begun is no earlier than that, so no interval still to come can reach back
// past the cutoff.
func (c *permClock) compactLocked() {
	c.folds++
	// Reads answered behind a held one are dropped here, so they are bounded
	// like done.
	live := c.reads[:0]
	for _, r := range c.reads {
		if c.pending[r.UnixNano()] > 0 {
			live = append(live, r)
		}
	}
	c.reads = live
	merged := mergeIntervals(c.done)
	cutoff := c.last
	if len(c.reads) > 0 {
		cutoff = c.reads[0]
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

// windowStart starts the window wall counts in, at the clock's own now, and
// returns it: what was counted before it is dropped, and an interval that
// spans it keeps only its part after. Taking the time under the lock is what
// makes the cut exact: every end before it has a response time before it.
func (c *permClock) windowStart() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := time.Now()
	c.startWindowLocked(at)
	return at
}

func (c *permClock) startWindowLocked(at time.Time) {
	c.floor = at
	// Everything folded ended at or before a cutoff no later than now.
	c.wall = 0
	keep := c.done[:0]
	for _, iv := range c.done {
		if iv.to.After(at) {
			if iv.from.Before(at) {
				iv.from = at
			}
			keep = append(keep, iv)
		}
	}
	c.done = keep
}

// windowEnd ends the window at the clock's own now and returns it: later
// responses count only up to it. Nothing folded can end after it, since a
// fold's cutoff is a read already begun.
func (c *permClock) windowEnd() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := time.Now()
	c.endWindowLocked(at)
	return at
}

func (c *permClock) endWindowLocked(at time.Time) {
	c.ceil = at
	keep := c.done[:0]
	for _, iv := range c.done {
		if iv.to.After(at) {
			iv.to = at
		}
		if iv.to.After(iv.from) {
			keep = append(keep, iv)
		}
	}
	c.done = keep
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
