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
	"testing"
	"time"
)

// A trace detaches its probes in the background, so the process must not
// exit while that is still running: exit would release the rest of the
// probes one at a time (about 30 ms each) instead of together.
func TestAwaitTraceTeardownWaitsForEveryBackgroundTeardown(t *testing.T) {
	finished := make(chan struct{})
	traceTeardown.Add(1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(finished)
		traceTeardown.Done()
	}()
	AwaitTraceTeardown()
	select {
	case <-finished:
	default:
		t.Fatal("AwaitTraceTeardown returned before the teardown finished")
	}
}

func TestAwaitTraceTeardownWithNothingPendingReturnsAtOnce(t *testing.T) {
	done := make(chan struct{})
	go func() { AwaitTraceTeardown(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("AwaitTraceTeardown blocked with no teardown pending")
	}
}
