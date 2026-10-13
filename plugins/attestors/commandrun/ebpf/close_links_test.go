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
	"io"
	"sync/atomic"
	"testing"
	"time"
)

// Detaching a kprobe waits out a kernel synchronization period (about 30 ms
// on 7.0.0-1014-aws, measured 2026-10-13). Consumer.Close detached its 37
// kprobes one after another, so every traced step paid about 1.2 s after the
// build had already exited. The detaches do not depend on each other, so
// closeAll runs them at once: the waits overlap instead of adding up.

type slowCloser struct {
	d      time.Duration
	closed *atomic.Int32
}

func (s slowCloser) Close() error {
	time.Sleep(s.d)
	s.closed.Add(1)
	return nil
}

func TestCloseAll_ClosesEveryLinkConcurrently(t *testing.T) {
	const n, each = 37, 30 * time.Millisecond
	var closed atomic.Int32
	closers := make([]io.Closer, n)
	for i := range closers {
		closers[i] = slowCloser{d: each, closed: &closed}
	}
	start := time.Now()
	closeAll(closers)
	took := time.Since(start)
	if got := closed.Load(); got != n {
		t.Fatalf("closed %d of %d links", got, n)
	}
	// Serial would be n*each (1.11 s). Allow generous scheduling slack, but
	// far below serial: the point is that the waits overlap.
	if limit := 10 * each; took > limit {
		t.Fatalf("closing %d links took %v; concurrent close should take about %v, serial took %v", n, took, each, n*each)
	}
}

func TestCloseAll_EmptyAndNil(t *testing.T) {
	closeAll(nil)
	closeAll([]io.Closer{})
}
