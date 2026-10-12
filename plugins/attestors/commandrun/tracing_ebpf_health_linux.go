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
	"os"
	"sync/atomic"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// collectorSource is the slice of *ebpf.Consumer that the events reader and
// the shutdown sequence use. It is an interface so the fault-injection tests
// in tracing_ebpf_health_linux_test.go can stand in for the kernel at exactly
// these boundaries.
type collectorSource interface {
	Read() (*ebpf.Event, error)
	DisableFilter() error
	Flush() error
	RingbufDrops() (openatDrops, readTapDrops uint64, err error)
	Close() error
}

// ErrCollectorUnhealthy marks a trace whose eBPF collector failed under the
// build: the reader stopped before shutdown asked it to, a record could not be
// read or decoded, the shutdown sequence failed, or the drop counters could not
// be measured. Callers test for it with errors.Is.
var ErrCollectorUnhealthy = errors.New("ebpf collector unhealthy")

// readCollectorEvents drains src into evCh until the source reports the drain
// sentinel or stopCh closes. The sentinel (the ring flushed or closed) is a
// clean exit only after shutdown asked for it: before that it means the
// collector stopped under the build, and everything the build did afterwards
// went unobserved. Every other read or decode failure is retained as well: a
// record the reader could not decode is an event the trace does not have, so
// it is a gap to report, not a transient to skip past. Reading continues so
// the records behind the bad one are still captured.
func readCollectorEvents(src collectorSource, evCh chan<- *ebpf.Event, stopCh <-chan struct{}, drainRequested *atomic.Bool) error {
	var faults readerFaults
	for {
		ev, err := src.Read()
		if err != nil {
			if ebpf.IsFlushedError(err) || errors.Is(err, os.ErrClosed) {
				if !drainRequested.Load() {
					faults.add(fmt.Errorf("events reader terminated before shutdown: %w", err))
				}
				return faults.err()
			}
			select {
			case <-stopCh:
				return faults.err()
			default:
			}
			faults.add(err)
			log.Debugf("(ebpf) events-ringbuf read failure %d (retained): %v", faults.n, err)
			continue
		}
		select {
		case evCh <- ev:
		case <-stopCh:
			return faults.err()
		}
	}
}

// readerFaults keeps the first few read failures and a count of all of them,
// so a ring that fails on every record cannot grow the verdict without bound.
type readerFaults struct {
	n     int
	first []error
}

const maxRetainedReaderFaults = 8

func (f *readerFaults) add(err error) {
	f.n++
	if len(f.first) < maxRetainedReaderFaults {
		f.first = append(f.first, err)
	}
}

func (f *readerFaults) err() error {
	if f.n == 0 {
		return nil
	}
	return fmt.Errorf("events reader: %d failure(s), first %d: %w", f.n, len(f.first), errors.Join(f.first...))
}

// shutdownCollector disables the kernel-side filter so no new events enter
// the ring, flushes the reader so it drains what is left, waits for the
// consumer pipeline to finish, and reads the drop counters. Every failure on
// that path is returned together, and a counter query that failed is an
// error, never a zero: "could not measure" and "measured zero drops" are
// different answers, and only the second one says the trace is complete.
func shutdownCollector(src collectorSource, drainRequested *atomic.Bool, awaitReader func()) (openatDrops, readTapDrops uint64, err error) {
	var errs []error
	if derr := src.DisableFilter(); derr != nil {
		errs = append(errs, fmt.Errorf("disable kernel filter: %w", derr))
	}
	drainRequested.Store(true)
	if ferr := src.Flush(); ferr != nil {
		errs = append(errs, fmt.Errorf("flush events ring: %w", ferr))
		// A flush the kernel refused has not released the reader, which is
		// waiting for the sentinel the flush was meant to deliver. Closing
		// the source makes its Read return ErrClosed so shutdown terminates;
		// the counter query below then fails on the closed map, and that
		// failure is kept too.
		if cerr := src.Close(); cerr != nil {
			errs = append(errs, fmt.Errorf("close after failed flush: %w", cerr))
		}
	}
	awaitReader()
	o, r, qerr := src.RingbufDrops()
	if qerr != nil {
		errs = append(errs, fmt.Errorf("read drop counters: %w", qerr))
	}
	return o, r, errors.Join(errs...)
}

// collectorOutcome decides what runEBPFTrace returns once the tracee has
// exited and the collector has shut down. A collector that failed is a trace
// that did not observe the whole build, whatever the build's exit code was, so
// the health error wins; the exit code is already recorded on the CommandRun
// and the parent ProcessInfo for the summary. With a healthy collector a
// non-zero exit is reported as exitStatusError, which Attest routes through
// exitOutcome and --ignore-command-exit-code. A health error is never an
// exitStatusError, so that flag cannot suppress it.
func collectorOutcome(health error, exitCode int) error {
	if health != nil {
		return fmt.Errorf("%w: %w", ErrCollectorUnhealthy, health)
	}
	if exitCode != 0 {
		return &exitStatusError{Code: exitCode}
	}
	return nil
}
