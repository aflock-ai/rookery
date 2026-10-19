// Copyright 2026 TestifySec, Inc.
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

// jade:ring local

package commandrun

import (
	"sync/atomic"
	"testing"
)

// #12603: when the trace ends, every open still queued for the capture pool
// is hashed. The trace's shutdown is: the dispatcher closes captureCh with
// opens still queued, then finish runs. If stop closed before the pools
// drained, each capture worker would choose at random between handing its
// open on and releasing it, and the build's last opens (the final link's
// inputs) would be dropped with no counter. Every queued open, in every
// trial and at every pool shape, must reach hash exactly once and none may
// be released; stop must be closed once finish returns.
func TestOpenPipelineHashesEveryQueuedOpenBeforeStopCloses(t *testing.T) {
	t.Parallel()
	const opens, trials = 2000, 50
	shapes := []struct{ capture, hash, buf int }{
		{1, 1, 1}, {16, 4, 1}, {16, 4, 512}, {128, 32, 0},
	}
	for _, shape := range shapes {
		for trial := 0; trial < trials; trial++ {
			in := make(chan int, opens)
			for i := 0; i < opens; i++ {
				in <- i
			}
			close(in)
			stop := make(chan struct{})
			hashed := make([]atomic.Int32, opens)
			var released atomic.Int32
			finish := startOpenPipeline(in, stop, shape.capture, shape.hash, shape.buf,
				func(int) {}, func(int) { released.Add(1) }, func(i int) { hashed[i].Add(1) })
			finish()
			select {
			case <-stop:
			default:
				t.Fatalf("shape %+v trial %d: stop still open after finish returned", shape, trial)
			}
			missing := 0
			for i := range hashed {
				if n := hashed[i].Load(); n != 1 {
					missing++
					if n > 1 {
						t.Fatalf("shape %+v trial %d: open %d hashed %d times", shape, trial, i, n)
					}
				}
			}
			if missing > 0 || released.Load() > 0 {
				t.Fatalf("shape %+v trial %d: %d of %d queued opens never hashed, %d released at shutdown",
					shape, trial, missing, opens, released.Load())
			}
		}
	}
}
