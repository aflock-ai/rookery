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

package commandrun

import "sync"

// startOpenPipeline runs the eBPF trace's two pools: captureWorkers read `in`
// and call capture on each open, then hand it to hashWorkers through a
// channel of size buf, which call hash. A capture worker that finds stop
// closed releases the open it holds and exits, so stop is what unblocks the
// pools when the trace is torn down early.
//
// The returned finish is the trace's shutdown, called once `in` is closed. It
// waits for the hash pool to drain and only then closes stop. Closing stop
// first let each capture worker pick at random between handing its open on
// and dropping it, which lost a random share of the build's LAST opens (the
// final link's inputs) with no counter and no gap (#12603, fixed in #12838).
func startOpenPipeline[T any](in <-chan T, stop chan struct{}, captureWorkers, hashWorkers, buf int,
	capture func(T), release func(T), hash func(T)) (finish func()) {
	out := make(chan T, buf)
	var captureWG, hashWG sync.WaitGroup
	for i := 0; i < captureWorkers; i++ {
		captureWG.Add(1)
		go func() {
			defer captureWG.Done()
			for item := range in {
				capture(item)
				select {
				case out <- item:
				case <-stop:
					release(item)
					return
				}
			}
		}()
	}
	go func() {
		captureWG.Wait()
		close(out)
	}()
	for i := 0; i < hashWorkers; i++ {
		hashWG.Add(1)
		go func() {
			defer hashWG.Done()
			for item := range out {
				hash(item)
			}
		}()
	}
	return func() {
		hashWG.Wait()
		close(stop)
	}
}
