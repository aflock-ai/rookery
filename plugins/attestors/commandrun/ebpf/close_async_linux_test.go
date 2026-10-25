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

//go:build linux

package ebpf

import (
	"sync/atomic"
	"testing"
	"time"
)

// Detaching the probes takes about 100 ms of kernel synchronization once the
// build has exited. CloseAsync lets the caller spend that time on the work
// that follows (hashing products, signing) and wait for it at the end.

func TestCloseAsyncReturnsBeforeTheReleaseAndCallsDoneOnce(t *testing.T) {
	c := &Consumer{}
	done := make(chan struct{}, 2)
	c.CloseAsync(func() { done <- struct{}{} })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("done was never called")
	}
	// A consumer already closing must not release twice, and must still call
	// done, so a caller counting teardowns (Add before, Done after) balances.
	c.CloseAsync(func() { done <- struct{}{} })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("done was not called for the second CloseAsync")
	}
	select {
	case <-done:
		t.Fatal("done was called more than once per CloseAsync")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestCloseAfterCloseAsyncIsANoOpAndNilSafe(t *testing.T) {
	var nilC *Consumer
	nilC.CloseAsync(nil) // must not panic
	if err := nilC.Close(); err != nil {
		t.Fatal(err)
	}

	c := &Consumer{}
	var ran atomic.Int32
	c.CloseAsync(func() { ran.Add(1) })
	if err := c.Close(); err != nil { // the deferred Close of a trace
		t.Fatal(err)
	}
	for i := 0; i < 500 && ran.Load() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if ran.Load() != 1 {
		t.Fatalf("done ran %d times, want 1", ran.Load())
	}
}
