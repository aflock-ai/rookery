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
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// These tests inject faults at the boundary between the tracer and the kernel
// collector (#12494, aflock-ai/rookery#291). None of them needs BPF
// privileges: the collector is scripted, and the thing under test is what the
// tracer does with a failure it is handed. A failure dropped at this boundary
// is a trace that silently did not observe the whole build, so every
// one of them has to reach Attest as an error.

// readStep is one scripted Read result.
type readStep struct {
	ev  *ebpf.Event
	err error
}

// scriptedCollector replays readSteps and then blocks in Read until Flush or
// Close releases it, the way a ringbuf reader with nothing queued does. Both
// release paths return os.ErrClosed: that is one of the two sentinels the
// reader treats as "the ring is done", and the test is about whether the
// tracer asked for that or not, not about which sentinel the kernel picked.
type scriptedCollector struct {
	mu      sync.Mutex
	steps   []readStep
	release chan struct{}
	once    sync.Once

	disableErr error
	flushErr   error
	drops      func() (uint64, uint64, error)

	disableCalls atomic.Int32
	flushCalls   atomic.Int32
	closeCalls   atomic.Int32
}

func newScriptedCollector(steps ...readStep) *scriptedCollector {
	return &scriptedCollector{
		steps:   steps,
		release: make(chan struct{}),
		drops:   func() (uint64, uint64, error) { return 0, 0, nil },
	}
}

func (s *scriptedCollector) Read() (*ebpf.Event, error) {
	s.mu.Lock()
	if len(s.steps) > 0 {
		st := s.steps[0]
		s.steps = s.steps[1:]
		s.mu.Unlock()
		return st.ev, st.err
	}
	s.mu.Unlock()
	<-s.release
	return nil, os.ErrClosed
}

func (s *scriptedCollector) DisableFilter() error {
	s.disableCalls.Add(1)
	return s.disableErr
}

// Flush releases a blocked Read only when it succeeds: a flush the kernel
// refused has not unblocked anything, which is the hang the tracer must
// resolve itself.
func (s *scriptedCollector) Flush() error {
	s.flushCalls.Add(1)
	if s.flushErr != nil {
		return s.flushErr
	}
	s.once.Do(func() { close(s.release) })
	return nil
}

func (s *scriptedCollector) Close() error {
	s.closeCalls.Add(1)
	s.once.Do(func() { close(s.release) })
	return nil
}

func (s *scriptedCollector) RingbufDrops() (uint64, uint64, error) {
	return s.drops()
}

// drainWith runs readCollectorEvents against src with the drain flag preset,
// and returns the reader's verdict plus how many events it delivered.
func drainWith(t *testing.T, src collectorSource, drainRequested bool) (delivered int, err error) {
	t.Helper()
	var flag atomic.Bool
	flag.Store(drainRequested)
	evCh := make(chan *ebpf.Event, 64)
	stopCh := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- readCollectorEvents(src, evCh, stopCh, &flag) }()
	select {
	case err := <-done:
		return len(evCh), err
	case <-time.After(5 * time.Second):
		t.Fatal("readCollectorEvents did not return")
		return 0, nil
	}
}

// TestRingbufDrops_UnavailableIsNotZero pins openat_consumer.go: a consumer
// with no drop-counter map cannot report a measurement, and "could not
// measure" is not the same answer as "measured zero drops".
func TestRingbufDrops_UnavailableIsNotZero(t *testing.T) {
	var nilConsumer *ebpf.Consumer
	if _, _, err := nilConsumer.RingbufDrops(); err == nil {
		t.Fatal("nil consumer: RingbufDrops returned (0, 0, nil), reporting an unmeasured ring as zero drops")
	}
	if _, _, err := (&ebpf.Consumer{}).RingbufDrops(); err == nil {
		t.Fatal("consumer without a ringbuf_drops map: RingbufDrops returned (0, 0, nil), reporting an unmeasured ring as zero drops")
	}
}

// TestReadCollectorEvents_SentinelBeforeDrainIsAnError: the ring reporting
// closed or flushed before shutdown asked for a drain means the collector
// stopped under the build. The events the build produced after that point
// were never read.
func TestReadCollectorEvents_SentinelBeforeDrainIsAnError(t *testing.T) {
	src := newScriptedCollector(readStep{ev: &ebpf.Event{}}, readStep{err: os.ErrClosed})
	delivered, err := drainWith(t, src, false)
	if delivered != 1 {
		t.Fatalf("delivered %d events before the sentinel, want 1", delivered)
	}
	if err == nil {
		t.Fatal("reader exited cleanly on a sentinel nobody asked for")
	}
}

// TestReadCollectorEvents_SentinelAfterDrainIsClean is the control: the
// sentinel shutdown asked for is the normal end of a trace.
func TestReadCollectorEvents_SentinelAfterDrainIsClean(t *testing.T) {
	src := newScriptedCollector(readStep{ev: &ebpf.Event{}}, readStep{ev: &ebpf.Event{}}, readStep{err: os.ErrClosed})
	delivered, err := drainWith(t, src, true)
	if err != nil {
		t.Fatalf("requested drain reported as a failure: %v", err)
	}
	if delivered != 2 {
		t.Fatalf("delivered %d events, want 2", delivered)
	}
}

// TestReadCollectorEvents_ReadAndDecodeFailuresAreRetained: a record the
// reader could not read or decode is an event the trace does not have. The
// reader keeps going, because the records after it are still worth having,
// but the verdict names the failures instead of logging them at debug.
func TestReadCollectorEvents_ReadAndDecodeFailuresAreRetained(t *testing.T) {
	short := errors.New("event too short: 2 bytes")
	unknown := errors.New("unknown event type 0x7f")
	ioErr := errors.New("read ringbuf: input/output error")
	src := newScriptedCollector(
		readStep{ev: &ebpf.Event{}},
		readStep{err: short},
		readStep{err: unknown},
		readStep{ev: &ebpf.Event{}},
		readStep{err: ioErr},
		readStep{err: os.ErrClosed},
	)
	delivered, err := drainWith(t, src, true)
	if delivered != 2 {
		t.Fatalf("delivered %d events around the failures, want 2 (the reader must keep reading)", delivered)
	}
	if err == nil {
		t.Fatal("three read/decode failures were skipped and the reader reported a clean trace")
	}
	for _, want := range []error{short, unknown, ioErr} {
		if !errors.Is(err, want) {
			t.Errorf("verdict %q does not carry %q", err, want)
		}
	}
	if !strings.Contains(err.Error(), "3") {
		t.Errorf("verdict %q does not count the failures", err)
	}
}

// TestShutdownCollector_FailuresSurface drives the shutdown sequence with
// each boundary failing in turn. A failure anywhere on it is returned, and
// a failed flush must not leave the reader blocked forever.
func TestShutdownCollector_FailuresSurface(t *testing.T) {
	disableErr := errors.New("update filter_flag: bad file descriptor")
	flushErr := errors.New("flush ringbuf: epoll: bad file descriptor")
	dropsErr := errors.New("lookup drops[openat]: map is closed")

	cases := []struct {
		name    string
		disable error
		flush   error
		drops   error
		wantErr []error
	}{
		{name: "healthy", wantErr: nil},
		{name: "disable fails", disable: disableErr, wantErr: []error{disableErr}},
		{name: "flush fails", flush: flushErr, wantErr: []error{flushErr}},
		{name: "drop counters unreadable", drops: dropsErr, wantErr: []error{dropsErr}},
		{name: "all three fail", disable: disableErr, flush: flushErr, drops: dropsErr, wantErr: []error{disableErr, flushErr, dropsErr}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := newScriptedCollector()
			src.disableErr = tc.disable
			src.flushErr = tc.flush
			if tc.drops != nil {
				src.drops = func() (uint64, uint64, error) { return 0, 0, tc.drops }
			}
			var flag atomic.Bool
			evCh := make(chan *ebpf.Event, 1)
			stopCh := make(chan struct{})
			readerDone := make(chan error, 1)
			go func() { readerDone <- readCollectorEvents(src, evCh, stopCh, &flag) }()

			type result struct {
				o, r uint64
				err  error
			}
			got := make(chan result, 1)
			go func() {
				o, r, err := shutdownCollector(src, &flag, func() { <-readerDone })
				got <- result{o, r, err}
			}()
			var res result
			select {
			case res = <-got:
			case <-time.After(5 * time.Second):
				t.Fatal("shutdownCollector did not terminate: the reader was left blocked")
			}
			if !flag.Load() {
				t.Error("drain was not marked as requested before the reader was released")
			}
			if tc.wantErr == nil {
				if res.err != nil {
					t.Fatalf("healthy shutdown reported %v", res.err)
				}
				return
			}
			if res.err == nil {
				t.Fatal("shutdown failures were discarded; shutdownCollector returned nil")
			}
			for _, want := range tc.wantErr {
				if !errors.Is(res.err, want) {
					t.Errorf("verdict %q does not carry %q", res.err, want)
				}
			}
			if tc.flush != nil && src.closeCalls.Load() == 0 {
				t.Error("flush failed and the source was never closed; a blocked reader would hang shutdown")
			}
		})
	}
}

// TestCollectorOutcome pins what the trace returns for each pairing of
// collector health and tracee exit code. A health failure wins over the exit
// status and is never an *exitStatusError, so Attest cannot route it through
// exitOutcome and --ignore-command-exit-code cannot suppress it.
func TestCollectorOutcome(t *testing.T) {
	health := errors.New("events reader terminated before shutdown")
	cases := []struct {
		name     string
		health   error
		exitCode int
	}{
		{name: "healthy, exit 0", exitCode: 0},
		{name: "healthy, exit 3", exitCode: 3},
		{name: "unhealthy, exit 0", health: health, exitCode: 0},
		{name: "unhealthy, exit 3", health: health, exitCode: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := collectorOutcome(tc.health, tc.exitCode)
			var xs *exitStatusError
			switch {
			case tc.health == nil && tc.exitCode == 0:
				if err != nil {
					t.Fatalf("healthy clean exit returned %v", err)
				}
			case tc.health == nil:
				if !errors.As(err, &xs) || xs.Code != tc.exitCode {
					t.Fatalf("healthy non-zero exit returned %v, want exitStatusError{%d}", err, tc.exitCode)
				}
			default:
				if err == nil {
					t.Fatal("collector health failure returned nil: an unobserved build was reported as attested")
				}
				if !errors.Is(err, ErrCollectorUnhealthy) {
					t.Errorf("%v is not ErrCollectorUnhealthy", err)
				}
				if !errors.Is(err, tc.health) {
					t.Errorf("%v does not carry the cause %v", err, tc.health)
				}
				if errors.As(err, &xs) {
					t.Errorf("%v is an exitStatusError, so --ignore-command-exit-code would suppress it", err)
				}
			}
		})
	}
}
