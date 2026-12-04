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

package commandrun

import (
	"errors"
	"fmt"
	"runtime/pprof"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An eBPF trace attaches and detaches BPF trampolines and kprobes, and on 6.1
// each of those waits in the kernel for an RCU grace period that needs every
// CPU and task to make progress. When the host starves the guest (debian12,
// 6.1.0-54, mint-hz-02 out of memory, #17125), the grace period does not end,
// a link close or attach never returns, and the test sat in that syscall until
// the package's 15-minute timeout took every later result with it. The kernel
// call cannot be interrupted, so the test bounds its wait instead: it fails
// with every goroutine's stack, and each later eBPF trace in the binary skips
// at once, since its attach would queue behind the stuck one. It skips rather
// than fails (#24983): one hung trace read as 29 failures, 28 of them saying
// only "see the first". The stuck test is the binary's one failure, so the run
// stays red, and the kernel matrix admits the skip by its text.

// ebpfTraceBound is how long one traced run may take. The slowest traced test
// takes under a minute on every kernel in the matrix.
var ebpfTraceBound = 5 * time.Minute

// errTraceStuck marks a trace that outlived its bound.
var errTraceStuck = errors.New("eBPF trace did not finish")

// errTraceQueued marks a trace refused because an earlier one is stuck. The
// kernel matrix's ExpectedSkips matches its text; change both together.
var errTraceQueued = errors.New("not traced: an earlier trace is still in the kernel and this one would queue behind it")

// ebpfTraceStuck holds the report of the first trace that outlived its bound.
var ebpfTraceStuck atomic.Pointer[string]

// runTraceBounded runs one trace and returns its error, or errTraceStuck when
// it is still running after bound. The stuck run is left behind: it is in a
// kernel call nothing can cancel.
func runTraceBounded(name string, bound time.Duration, run func() error) error {
	if prev := ebpfTraceStuck.Load(); prev != nil {
		return fmt.Errorf("%w: %s (that test is this binary's failure)", errTraceQueued, *prev)
	}
	done := make(chan error, 1)
	go func() { done <- run() }()
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
	}
	report := fmt.Sprintf("%s still tracing after %v", name, bound)
	if !ebpfTraceStuck.CompareAndSwap(nil, &report) {
		report = *ebpfTraceStuck.Load()
	}
	var stacks strings.Builder
	_ = pprof.Lookup("goroutine").WriteTo(&stacks, 1)
	return fmt.Errorf("%w: %s\ngoroutines:\n%s", errTraceStuck, report, stacks.String())
}

// A trace that never returns fails at its bound with the stacks that show
// where it is stuck, and the next trace is refused at once naming the stuck one.
func TestRunTraceBoundedFailsAStuckTraceAtItsBound(t *testing.T) {
	prev := ebpfTraceStuck.Swap(nil)
	t.Cleanup(func() { ebpfTraceStuck.Store(prev) })
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })

	start := time.Now()
	err := runTraceBounded("TestStuck", 50*time.Millisecond, func() error {
		<-block
		return nil
	})
	if !errors.Is(err, errTraceStuck) {
		t.Fatalf("a trace that never returned gave %v, want errTraceStuck", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("the bound was 50ms and the wait took %v", took)
	}
	if !strings.Contains(err.Error(), "TestStuck still tracing after 50ms") || !strings.Contains(err.Error(), "TestRunTraceBoundedFailsAStuckTraceAtItsBound") {
		t.Fatalf("the failure must name the stuck trace and carry the goroutine stacks, got:\n%.2000s", err)
	}

	ran := false
	err = runTraceBounded("TestNext", time.Hour, func() error { ran = true; return nil })
	if ran || !errors.Is(err, errTraceQueued) || errors.Is(err, errTraceStuck) || !strings.Contains(err.Error(), "TestStuck still tracing") {
		t.Fatalf("the trace after a stuck one ran=%v err=%v; want it refused at once, naming TestStuck", ran, err)
	}
}

// A trace that returns in time gives its own error, and leaves nothing marked
// stuck.
func TestRunTraceBoundedReturnsTheTracesOwnError(t *testing.T) {
	prev := ebpfTraceStuck.Swap(nil)
	t.Cleanup(func() { ebpfTraceStuck.Store(prev) })
	want := errors.New("exit status 3")
	if err := runTraceBounded("TestQuick", time.Minute, func() error { return want }); err != want {
		t.Fatalf("got %v, want the trace's own error", err)
	}
	if err := runTraceBounded("TestQuick", time.Minute, func() error { return nil }); err != nil {
		t.Fatalf("got %v, want nil", err)
	}
	if ebpfTraceStuck.Load() != nil {
		t.Fatal("a trace that finished in time marked the binary stuck")
	}
}
