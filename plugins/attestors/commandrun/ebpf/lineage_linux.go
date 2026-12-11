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
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
)

// LineageReader reads the build's fork lineage (task_state.lineage in
// task_storage) for a task named by a pidfd. The kernel sets it in the fork
// hook, before the child runs, for every child of a task that has it, and
// cilock's own threads have it from the sentinel, so it names exactly the
// tasks forked from cilock since the filter was enabled, whatever process
// group or session they moved to. It is a clone of the map: it stays
// readable after the Consumer is closed, for the fanotify events read after
// the trace.
type LineageReader struct {
	mu sync.RWMutex
	m  *ebpf.Map
	// preemptible: the kernel can preempt the lookup, so it runs unpreempted
	// (the fanotify handler reads a lineage per event while the build runs).
	preemptible bool
}

// TakeLineage returns a LineageReader, or nil when no fork hook that carries
// lineage attached (the lineage bit would then be set on no child, and a
// reader would call every build process foreign) or the map cannot be
// cloned.
func (c *Consumer) TakeLineage() *LineageReader {
	if c == nil || c.coll == nil || !c.lineageForks {
		return nil
	}
	m, ok := c.coll.Maps["task_storage"]
	if !ok {
		return nil
	}
	cl, err := m.Clone()
	if err != nil {
		return nil
	}
	return &LineageReader{m: cl, preemptible: c.kernelPreempt.Preemptible}
}

// taskState mirrors struct task_state in openat_kprobe.bpf.c.
type taskState struct {
	Watched uint8
	Lineage uint8
	_       [6]uint8
}

// Of reports whether the task behind pidfd carries the build's lineage. A
// task with no task_storage entry has none: the fork hook creates the entry
// for every child of a lineage task (a creation that fails is counted in
// AdmissionCapture.LineageFail). Any other lookup failure is an error.
func (l *LineageReader) Of(pidfd int) (bool, error) {
	if l == nil {
		return false, errors.New("no lineage reader")
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.m == nil {
		return false, errors.New("lineage reader closed")
	}
	key := int32(pidfd) //nolint:gosec // G115: an fd
	var v taskState
	var err error
	unpreempted(l.preemptible, func() { err = l.m.Lookup(&key, &v) })
	if err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("task_storage lookup: %w", err)
	}
	return v.Lineage != 0, nil
}

// Close drops the map. Nil-safe, idempotent; Of fails after it.
func (l *LineageReader) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m != nil {
		_ = l.m.Close()
		l.m = nil
	}
}
