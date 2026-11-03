// jade:ring local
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
	"sync"
	"testing"
	"time"
)

var t0 = time.Unix(1_000_000, 0)

func at(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }

// Sixteen openers blocked over the same 10 ms cost the build 10 ms of wall,
// and 160 ms summed over the openers.
func TestPermClockWallIsTheUnionNotTheSum(t *testing.T) {
	var c permClock
	for range 16 {
		c.begin(at(0))
	}
	for range 16 {
		c.end(at(0), at(10))
	}
	got := c.snapshot()
	if got.Wall != 10*time.Millisecond || got.Sum != 160*time.Millisecond || got.Events != 16 {
		t.Fatalf("got %+v, want wall 10ms sum 160ms events 16", got)
	}
}

// Disjoint waits add; the idle time between them does not count.
func TestPermClockDisjointWaitsAdd(t *testing.T) {
	var c permClock
	c.begin(at(0))
	c.end(at(0), at(3))
	c.begin(at(100))
	c.end(at(100), at(105))
	if got := c.snapshot(); got.Wall != 8*time.Millisecond || got.Sum != 8*time.Millisecond {
		t.Fatalf("got %+v, want wall 8ms sum 8ms", got)
	}
}

// Two events from one read: the first is answered before the second is
// dispatched. The read-to-first-answer stretch is counted once.
func TestPermClockBatchDispatchDoesNotDoubleCount(t *testing.T) {
	var c permClock
	c.begin(at(0))
	c.end(at(0), at(4)) // a worker answered event 1 while the reader still held event 2
	c.begin(at(0))      // event 2, same read time
	c.end(at(0), at(6))
	got := c.snapshot()
	if got.Wall != 6*time.Millisecond {
		t.Fatalf("wall = %v, want 6ms (0..6 once)", got.Wall)
	}
	if got.Sum != 10*time.Millisecond {
		t.Fatalf("sum = %v, want 10ms (4 + 6)", got.Sum)
	}
}

// Overlapping, staggered waits: union of [0,10] and [5,20] is 20.
func TestPermClockOverlapUnion(t *testing.T) {
	var c permClock
	c.begin(at(0))
	c.begin(at(5))
	c.end(at(0), at(10))
	c.end(at(5), at(20))
	if got := c.snapshot(); got.Wall != 20*time.Millisecond || got.Sum != 25*time.Millisecond {
		t.Fatalf("got %+v, want wall 20ms sum 25ms", got)
	}
}

// Ends that reach the lock out of order: the waits of [0,20] and [0,10] are
// 20 ms of wall whichever end is recorded last (Codex review of #16931).
func TestPermClockOutOfOrderEndsKeepTheLatest(t *testing.T) {
	var c permClock
	c.begin(at(0))
	c.begin(at(0))
	c.end(at(0), at(20))
	c.end(at(0), at(10))
	if got := c.snapshot(); got.Wall != 20*time.Millisecond || got.Sum != 30*time.Millisecond {
		t.Fatalf("got %+v, want wall 20ms sum 30ms", got)
	}
	// The next interval starts after 20 ms even if its read time is earlier.
	c.begin(at(15))
	c.end(at(15), at(25))
	if got := c.snapshot(); got.Wall != 25*time.Millisecond {
		t.Fatalf("wall = %v after a second interval, want 25ms", got.Wall)
	}
}

// A response recorded after a later event has begun: [0,10] and [20,30] are
// 20 ms, not the 30 ms an outstanding count gives (Codex review of #16931).
func TestPermClockLateEndDoesNotBridgeAGap(t *testing.T) {
	var c permClock
	c.begin(at(0))
	c.begin(at(20))
	c.end(at(0), at(10))
	c.end(at(20), at(30))
	if got := c.snapshot(); got.Wall != 20*time.Millisecond || got.Sum != 20*time.Millisecond {
		t.Fatalf("got %+v, want wall 20ms sum 20ms", got)
	}
}

// A read timestamped before an answered event's response but begun after it
// (the reader was still parsing its batch) overlaps it: [0,20] and [15,30]
// are 30 ms, across a compaction in between.
func TestPermClockReadTakenBeforeAnEarlierResponseOverlapsIt(t *testing.T) {
	var c permClock
	c.begin(at(0))
	c.end(at(0), at(20))
	c.mu.Lock()
	c.compactLocked()
	c.mu.Unlock()
	c.begin(at(15))
	c.end(at(15), at(30))
	if got := c.snapshot(); got.Wall != 30*time.Millisecond {
		t.Fatalf("wall = %v, want 30ms", got.Wall)
	}
}

// Compaction keeps the union exact and the buffer bounded: 3*compactAt
// disjoint 1 ms waits, 1 ms apart, are 3*compactAt ms.
func TestPermClockCompactionIsExactAndBounded(t *testing.T) {
	var c permClock
	for i := range 3 * compactAt {
		c.begin(at(2 * i))
		c.end(at(2*i), at(2*i+1))
	}
	if got := c.snapshot(); got.Wall != time.Duration(3*compactAt)*time.Millisecond {
		t.Fatalf("wall = %v, want %v", got.Wall, time.Duration(3*compactAt)*time.Millisecond)
	}
	if len(c.done) >= compactAt {
		t.Fatalf("%d intervals held, want fewer than %d", len(c.done), compactAt)
	}
}

// One event held outstanding while 20,000 later ones are answered: nothing
// can fold past its read, and compaction backs off instead of running on
// every response (Codex review of #16931). The union stays exact.
func TestPermClockAHeldEventDoesNotMakeEveryResponseCompact(t *testing.T) {
	var c permClock
	c.begin(at(0))
	const later = 20000
	for i := 1; i <= later; i++ {
		c.begin(at(2 * i))
		c.end(at(2*i), at(2*i+1))
	}
	if c.folds > 4 {
		t.Fatalf("%d compactions for %d responses behind a held event, want a handful", c.folds, later)
	}
	if len(c.pending) != 1 || len(c.reads) > c.next {
		t.Fatalf("pending %d reads %d (next compaction at %d), want only the held read pending and reads bounded",
			len(c.pending), len(c.reads), c.next)
	}
	c.end(at(0), at(1))
	if got := c.snapshot(); got.Wall != time.Duration(later+1)*time.Millisecond {
		t.Fatalf("wall = %v, want %v", got.Wall, time.Duration(later+1)*time.Millisecond)
	}
}

// Waits count only inside the build's run: a wait that began during setup
// counts from the start, one still outstanding at the build's exit counts up
// to it, and one wholly after it not at all (Codex review of #16951).
func TestPermClockCountsOnlyTheRunWindow(t *testing.T) {
	var c permClock
	c.begin(at(0))
	c.end(at(0), at(5)) // setup, before the run
	c.begin(at(8))      // spans the start at 10
	c.mu.Lock()
	c.startWindowLocked(at(10))
	c.mu.Unlock()
	c.end(at(8), at(12))
	c.begin(at(40)) // still outstanding at the exit at 50
	c.mu.Lock()
	c.endWindowLocked(at(50))
	c.mu.Unlock()
	c.end(at(40), at(70))
	c.begin(at(80)) // wholly after the exit
	c.end(at(80), at(90))
	if got := c.snapshot(); got.Wall != 12*time.Millisecond {
		t.Fatalf("wall = %v, want 12ms (10..12 and 40..50)", got.Wall)
	}
}

// The window cut also applies to intervals answered before it but not yet
// folded: one that ends after the exit is cut there.
func TestPermClockWindowEndCutsHeldIntervals(t *testing.T) {
	var c permClock
	c.begin(at(0))
	c.end(at(0), at(30))
	c.mu.Lock()
	c.startWindowLocked(at(0))
	c.endWindowLocked(at(20))
	c.mu.Unlock()
	if got := c.snapshot(); got.Wall != 20*time.Millisecond {
		t.Fatalf("wall = %v, want 20ms", got.Wall)
	}
}

// Many concurrent ends over intervals that overlap into one: the wall is
// exactly the first read to the latest response.
func TestPermClockConcurrentUse(t *testing.T) {
	var c permClock
	var wg sync.WaitGroup
	for i := range 64 {
		c.begin(at(i))
	}
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.addHash(time.Millisecond)
			c.end(at(i), at(i+100))
		}()
	}
	wg.Wait()
	got := c.snapshot()
	if got.Events != 64 || got.Hash != 64*time.Millisecond || got.Sum != 6400*time.Millisecond {
		t.Fatalf("got %+v", got)
	}
	// Every interval overlaps the first, so the union is 0..163 ms, whatever
	// order the ends took the lock in.
	if got.Wall != 163*time.Millisecond {
		t.Fatalf("wall = %v, want 163ms", got.Wall)
	}
}

// The cost of the accounting on the handler's path: one begin and one end per
// permission event, plus the clock read for the response.
func BenchmarkPermAccounting(b *testing.B) {
	var c permClock
	readAt := time.Now()
	for b.Loop() {
		c.begin(readAt)
		c.end(readAt, time.Now())
	}
}
