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

package commandrun

import (
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gcPauses counts the collector's stop-the-world pauses so far.
func gcPauses() uint64 {
	s := []metrics.Sample{{Name: "/sched/pauses/total/gc:seconds"}}
	metrics.Read(s)
	var n uint64
	for _, c := range s[0].Value.Float64Histogram().Counts {
		n += c
	}
	return n
}

// TestQuiesceCollectorLeavesNoCycleStarting is the #15542 race without the
// fork. A heap-triggered gcStart passes its trigger test and then spends a
// while (gcBgMarkStartWorkers, gcResetMarkState, worldsema) with gcphase still
// _GCoff before it stops the world. SetGCPercent(-1) alone only waits for a
// mark phase that has already begun, so it returns inside that window, and
// the stop-the-world lands during the vfork it was meant to protect.
//
// The window can only be shown after the fact: once the collector is
// quiesced, no stop-the-world may happen while allocation keeps going.
func TestQuiesceCollectorLeavesNoCycleStarting(t *testing.T) {
	prev := debug.SetGCPercent(1)
	defer debug.SetGCPercent(prev)

	var stop atomic.Bool
	var wg sync.WaitGroup
	// Two allocators keep the collector cycling: with GC percent 1 nearly
	// every allocation starts a cycle. They are throttled, because while the
	// collector is off nothing bounds the heap: unthrottled, two of them took
	// this test to 13.8 GB resident in 10 s (tracebench-1, GOMAXPROCS=2) and
	// the 2-vCPU kernel-matrix guests hung until their deadline (#15559).
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var keep [][]byte
			for !stop.Load() {
				keep = append(keep, make([]byte, 64<<10))
				if len(keep) > 16 {
					keep = keep[1:]
				}
				time.Sleep(100 * time.Microsecond)
			}
		}()
	}
	defer func() { stop.Store(true); wg.Wait() }()

	deadline := time.Now().Add(5 * time.Second)
	for i := 0; i < 3000 && time.Now().Before(deadline); i++ {
		began := time.Now()
		restore := quiesceCollector()
		// A start waits on this, so it must be quick on a small runner too.
		if took := time.Since(began); took > time.Second {
			restore()
			t.Fatalf("iteration %d: quiescing the collector took %s", i, took)
		}
		before := gcPauses()
		// Long enough for a cycle that slipped past the trigger test to
		// reach its stop-the-world.
		spin := time.Now().Add(time.Millisecond)
		for time.Now().Before(spin) {
		}
		after := gcPauses()
		restore()
		if after != before {
			t.Fatalf("iteration %d: the collector stopped the world after it was quiesced (%d -> %d pauses): "+
				"its stop-the-world would land inside the vfork window", i, before, after)
		}
	}
}
