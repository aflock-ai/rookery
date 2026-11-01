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

	"github.com/cilium/ebpf/link"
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

// gatedLink is a link whose Close waits for the test to open its gate, which
// stands in for the kernel synchronization a real detach waits out. The nil
// embedded link.Link supplies the interface's unexported method.
type gatedLink struct {
	link.Link
	gate   chan struct{}
	closes atomic.Int32
}

func (g *gatedLink) Close() error {
	g.closes.Add(1)
	<-g.gate
	return nil
}

// With a release that takes as long as the test says, CloseAsync must return
// before it finishes, must not call done until it has, and a second call or a
// Close made meanwhile must neither release again nor wait for the first. A
// release run in line would block the first call on the gate and fail here.
func TestCloseAsyncDoesNotWaitForARelease(t *testing.T) {
	g := &gatedLink{gate: make(chan struct{})}
	c := &Consumer{links: []link.Link{g}}

	done := make(chan struct{}, 2)
	returned := make(chan struct{})
	go func() {
		c.CloseAsync(func() { done <- struct{}{} })
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		close(g.gate)
		t.Fatal("CloseAsync waited for the release to finish")
	}
	select {
	case <-done:
		close(g.gate)
		t.Fatal("done was called while the release was still running")
	case <-time.After(50 * time.Millisecond):
	}

	// A consumer mid-release: done at once, no second release, Close returns.
	// The call runs off the test goroutine, as the first does: a regression
	// that waits for the ongoing release must fail here within 5s, not hang
	// the suite until its timeout (#16245).
	returned2 := make(chan struct{})
	go func() {
		c.CloseAsync(func() { done <- struct{}{} })
		close(returned2)
	}()
	select {
	case <-returned2:
	case <-time.After(5 * time.Second):
		close(g.gate)
		t.Fatal("a second CloseAsync waited for the release already running")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(g.gate)
		t.Fatal("done was not called at once for a consumer already closing")
	}
	closed := make(chan struct{})
	go func() { _ = c.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		close(g.gate)
		t.Fatal("Close waited for a release already running")
	}

	close(g.gate)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("done was not called after the release finished")
	}
	if n := g.closes.Load(); n != 1 {
		t.Fatalf("the link was closed %d times, want 1", n)
	}
}
