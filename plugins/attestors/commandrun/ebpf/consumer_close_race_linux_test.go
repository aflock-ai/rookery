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
	"errors"
	"os"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

// TestConsumer_CloseWhileReadingReturnsErrClosed: the tracer's shutdown path
// closes the consumer while the reader goroutine is still looping on Read
// (#12494, review round 1). Read must come back with os.ErrClosed, not a nil
// dereference, and under -race the two goroutines must not touch the reader
// pointer unsynchronised. The reader loops on a short deadline so it keeps
// re-entering Read while Close runs; nothing is ever written to the ring.
// Needs a BPF ring buffer map (CAP_BPF or unprivileged bpf); skipped where the
// kernel refuses one.
func TestConsumer_CloseWhileReadingReturnsErrClosed(t *testing.T) {
	m, err := cebpf.NewMap(&cebpf.MapSpec{Type: cebpf.RingBuf, MaxEntries: 4096})
	if err != nil {
		t.Skipf("cannot create a BPF ring buffer here: %v", err)
	}
	defer m.Close()
	r, err := ringbuf.NewReader(m)
	if err != nil {
		t.Fatalf("ringbuf reader: %v", err)
	}
	c := &Consumer{reader: r}

	readErr := make(chan error, 1)
	go func() {
		for {
			// Same goroutine as the Read, so this never contends with it.
			r.SetDeadline(time.Now().Add(time.Millisecond))
			_, err := c.Read()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
			readErr <- err
			return
		}
	}()
	time.Sleep(30 * time.Millisecond)

	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// The race is the write: Read checks and dereferences c.reader without
	// a lock, so a Close that clears the field can land between the check
	// and the dereference. The fix is for Close to leave the pointer set
	// and let the closed reader answer os.ErrClosed. The -race detector
	// cannot reliably see the window (the poller's mutex orders most
	// schedules), so the invariant is asserted directly.
	if c.reader == nil {
		t.Fatal("Close cleared c.reader, the pointer a concurrent Read dereferences")
	}
	select {
	case err := <-readErr:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("Read during Close returned %v, want os.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read was not released by Close")
	}
	// A Read that lands after Close, and a second Close, are both ordinary.
	if _, err := c.Read(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Read after Close returned %v, want os.ErrClosed", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}
