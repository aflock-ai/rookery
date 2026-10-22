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
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// eventAdmission decides which kernel events enter the trace. The kernel's
// filter (emit_filter in openat_kprobe.bpf.c) already walked the event's
// ancestry; the userspace watched set re-checks it against the pids it has
// seen, and a process whose parent had emitted nothing yet (a shell
// subshell that only forks, a JVM launcher) used to be discarded with all
// its descendants: events-rejected-by-userspace on an ordinary build
// (#13342). An event whose parent is not yet known is now held, under that
// parent, until the parent is admitted, and replayed in arrival order.
//
// When the trace's pids are this process's own (cilock runs in the host's
// pid namespace, where the kernel's global pids are the ones /proc names),
// a held event's ancestry is also read from /proc: a live parent that never
// emitted an event but descends from a watched process admits the event at
// once. In a nested pid namespace /proc would name other processes, so only
// the replay applies.
//
// An event still held when the stream ends is counted as rejected, as
// before: its ancestry never reached the trace.
type eventAdmission struct {
	watched *watchedSet
	// held maps a parent tgid to the events waiting for it, in order.
	held  map[uint32][]*ebpf.Event
	nHeld int
	// procRoot is "/proc"; tests point it at a fixture. "" disables the
	// ancestry read.
	procRoot string

	rejected, execsRejected uint64
}

// maxHeldEvents bounds the memory the held events can take. Past it an
// event that cannot be admitted is rejected at once.
const maxHeldEvents = 1 << 16

// maxAncestryDepth matches emit_filter's ancestor walk.
const maxAncestryDepth = 6

func newEventAdmission(watched *watchedSet, procRoot string) *eventAdmission {
	return &eventAdmission{watched: watched, held: map[uint32][]*ebpf.Event{}, procRoot: procRoot}
}

// hostPidNamespace reports whether the kernel's global pids are this
// process's own: the BPF sentinel recorded cilock's global tgid as
// rootParent, and it is our pid.
func hostPidNamespace(rootParent uint32) bool {
	return rootParent != 0 && int(rootParent) == os.Getpid()
}

// eventTask returns the task an event came from.
func eventTask(ev *ebpf.Event) (pid, tgid, ppid uint32, ok bool) {
	switch {
	case ev.Openat != nil:
		return ev.Openat.PID, ev.Openat.TGID, ev.Openat.PPID, true
	case ev.Execve != nil:
		return ev.Execve.PID, ev.Execve.TGID, ev.Execve.PPID, true
	case ev.FileOp != nil:
		return ev.FileOp.PID, ev.FileOp.TGID, ev.FileOp.PPID, true
	case ev.Security != nil:
		return ev.Security.PID, ev.Security.TGID, ev.Security.PPID, true
	case ev.Write != nil:
		return ev.Write.PID, ev.Write.TGID, ev.Write.PPID, true
	case ev.Net != nil:
		return ev.Net.PID, ev.Net.TGID, ev.Net.PPID, true
	case ev.Send != nil:
		return ev.Send.PID, ev.Send.TGID, ev.Send.PPID, true
	}
	return 0, 0, 0, false
}

// admit dispatches ev if its task is in the trace, then every held event the
// admission unblocks; otherwise it holds ev. It reports false when dispatch
// does (the trace is stopping).
//
// Events held for ev's ancestors arrived before ev, and some may be ev's own
// process's (an open held, then a write admitted once its parent is known):
// they are replayed first, oldest generation first, so the dispatcher sees
// each process's syscalls in the order they were made. Without that the
// write would be recorded before the open that names its descriptor.
func (a *eventAdmission) admit(ev *ebpf.Event, dispatch func(*ebpf.Event) bool) bool {
	pid, tgid, ppid, ok := eventTask(ev)
	if !ok {
		return true // no task: nothing the dispatcher records
	}
	// The parent may have joined the watched set without a release (the
	// hasher's addAndReturnNew), so its held events are replayed here too.
	replay := []uint32{ppid}
	if !a.watched.matchAndAdd(pid, tgid, ppid) {
		ancestors, ok := a.adoptByAncestry(pid, tgid, ppid)
		if !ok {
			a.hold(ppid, ev)
			return true
		}
		replay = ancestors // oldest first, ending with ppid
	}
	if !a.release(replay, dispatch) {
		a.reject(ev) // the trace stopped before recording it
		return false
	}
	if !dispatch(ev) {
		a.reject(ev) // the trace stopped before recording it
		return false
	}
	return a.release([]uint32{pid, tgid}, dispatch)
}

func (a *eventAdmission) hold(ppid uint32, ev *ebpf.Event) {
	if a.nHeld >= maxHeldEvents {
		a.reject(ev)
		return
	}
	a.held[ppid] = append(a.held[ppid], ev)
	a.nHeld++
}

func (a *eventAdmission) reject(ev *ebpf.Event) {
	a.rejected++
	if ev.Execve != nil {
		a.execsRejected++
	}
}

// release dispatches the events held for each newly admitted task, and
// transitively for the tasks those events admit.
func (a *eventAdmission) release(queue []uint32, dispatch func(*ebpf.Event) bool) bool {
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]
		evs := a.held[parent]
		if len(evs) == 0 {
			continue
		}
		delete(a.held, parent)
		a.nHeld -= len(evs)
		for i, ev := range evs {
			pid, tgid, ppid, _ := eventTask(ev)
			if !a.watched.matchAndAdd(pid, tgid, ppid) {
				a.hold(ppid, ev) // cannot happen: its parent was just admitted
				continue
			}
			if !dispatch(ev) {
				// The trace stopped: this event and the rest of the batch
				// were taken off the held set and will never be recorded,
				// so they are counted here. Batches still held are counted
				// by rejectHeld.
				for _, lost := range evs[i:] {
					a.reject(lost)
				}
				return false
			}
			queue = append(queue, pid, tgid)
		}
	}
	return true
}

// flush runs when the event stream has ended: events whose parent was
// admitted after they were held (by the hasher's own additions) are
// dispatched, and the rest are counted as rejected.
func (a *eventAdmission) flush(dispatch func(*ebpf.Event) bool) {
	for {
		var ready []uint32
		for parent := range a.held {
			if a.watched.has(parent) {
				ready = append(ready, parent)
			}
		}
		if len(ready) == 0 {
			break
		}
		if !a.release(ready, dispatch) {
			return
		}
	}
	a.rejectHeld()
}

// rejectHeld counts every event still held as rejected.
func (a *eventAdmission) rejectHeld() {
	for parent, evs := range a.held {
		for _, ev := range evs {
			a.reject(ev)
		}
		delete(a.held, parent)
	}
	a.nHeld = 0
}

// adoptByAncestry admits a task whose parent has emitted nothing yet when
// /proc shows the parent descending from a watched process, as the kernel's
// ancestor walk did. Every process on the path is added to the watched set,
// and returned oldest first, starting with the watched ancestor, so the
// caller can replay what was held for them.
func (a *eventAdmission) adoptByAncestry(pid, tgid, ppid uint32) ([]uint32, bool) {
	if a.procRoot == "" || ppid == 0 {
		return nil, false
	}
	chain := []uint32{ppid}
	cur := ppid
	for range maxAncestryDepth {
		next, ok := readPPid(a.procRoot, cur)
		if !ok || next == 0 || next == cur {
			return nil, false
		}
		if a.watched.has(next) {
			topDown := []uint32{next}
			for i := len(chain) - 1; i >= 0; i-- {
				parent := next
				if i < len(chain)-1 {
					parent = chain[i+1]
				}
				a.watched.addAndReturnNew(chain[i], parent)
				topDown = append(topDown, chain[i])
			}
			return topDown, a.watched.matchAndAdd(pid, tgid, ppid)
		}
		chain = append(chain, next)
		cur = next
	}
	return nil, false
}

// readPPid reads the PPid line of <procRoot>/<pid>/status.
func readPPid(procRoot string, pid uint32) (uint32, bool) {
	b, err := os.ReadFile(filepath.Join(procRoot, fmt.Sprint(pid), "status"))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "PPid:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
			return uint32(n), err == nil //nolint:gosec // ParseUint bitSize 32 bounds n
		}
	}
	return 0, false
}

// has reports whether pid is in the watched set.
func (w *watchedSet) has(pid uint32) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.pid[pid]
}
