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
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// eventAdmission decides how kernel events enter the trace. The kernel
// already decided which tasks are the build's: emit_filter
// (openat_kprobe.bpf.c) emits only their events and says in each header how
// it knew. A task forked by a traced one carries task_storage.lineage, set on
// the task itself at the fork, and its events carry HdrLineage: descent from
// the build is proven. A task the kernel matched any other way (watched_pids,
// its ancestor walk, a failed task-storage read) carries HdrHeuristic.
//
// Userspace used to re-decide from the pid numbers it had seen: an event
// whose parent had not spoken was held under the parent's number, proven when
// an event with that number was admitted, and rejected if none ever was. In a
// container (a nested pid namespace) a parent that only forks never speaks,
// and millions of its descendants' events per Go build were rejected
// (#13342). And a pid number is not a task: a held event's parent can exit and
// an unrelated task, even a lineage one, reuse its number, which then
// "proved" the held event (Codex on #16187 and #16264). The same holds for a
// number userspace already watches: the task behind it may have exited and
// the number gone to a process that is not the build's.
//
// So nothing is proven by a number. A lineage event is dispatched when it
// arrives, proven. Every other event is dispatched when it arrives too, in
// order, flagged HdrUnproven: it is in the trace and its process record says
// descent unproven (heuristicEvents, groupOnly), so it is never signed as one
// of the build's materials or products. Nothing is held and nothing is
// rejected; only an event the trace stopped before recording counts as
// rejected.
//
// The header also names each task for its lifetime (#16198): a number paired
// with its task's start_time, which no later holder of the number shares. A
// lineage event proves its process, (tgid, leader start), and a heuristic
// event of that same process is proven: a thread of a build process, or the
// process's own event whose task-storage read failed (fill_hdr). A later
// process that reused the tgid has another leader start. A zero start (the
// kernel could not read it) names nothing.
//
// The parent's lifetime (ppid, parent start) proves nothing: a process that
// entered a build's pid namespace by setns and exited leaves its children to
// the namespace's init, which may be the build's, so being a proven
// process's child is not descent from it.
type eventAdmission struct {
	// watched caches each admitted task's cwd, which resolves its relative
	// paths. Its membership proves nothing.
	watched *watchedSet

	// provenProcs holds the processes a lineage event proved, each by
	// (tgid, group leader start_time).
	provenProcs map[taskLifetime]bool

	// lineageEvents counts events admitted on the kernel's lineage bit, and
	// lifetimeEvents the heuristic ones proven by a proven process lifetime.
	lineageEvents  uint64
	lifetimeEvents uint64
	// heuristicEvents counts events admitted without proven descent, and
	// groupOnly their distinct processes (tgids).
	heuristicEvents uint64
	groupOnly       map[uint32]bool

	rejected, execsRejected uint64
}

func newEventAdmission(watched *watchedSet) *eventAdmission {
	return &eventAdmission{watched: watched, groupOnly: map[uint32]bool{}, provenProcs: map[taskLifetime]bool{}}
}

// taskLifetime is a pid number paired with its task's start_time: one task
// for the boot, where the number alone names whichever task holds it now.
type taskLifetime struct {
	num   uint32
	start uint64
}

// eventLifetime returns the header's start times.
func eventLifetime(ev *ebpf.Event) ebpf.TaskLifetime {
	switch {
	case ev.Openat != nil:
		return ev.Openat.TaskLifetime
	case ev.Execve != nil:
		return ev.Execve.TaskLifetime
	case ev.FileOp != nil:
		return ev.FileOp.TaskLifetime
	case ev.Security != nil:
		return ev.Security.TaskLifetime
	case ev.Write != nil:
		return ev.Write.TaskLifetime
	case ev.Net != nil:
		return ev.Net.TaskLifetime
	case ev.Send != nil:
		return ev.Send.TaskLifetime
	}
	return ebpf.TaskLifetime{}
}

// provenByLifetime reports whether ev's process is one a lineage event
// proved, matched by tgid and group leader start time.
func (a *eventAdmission) provenByLifetime(ev *ebpf.Event, tgid uint32) bool {
	s := eventLifetime(ev).LeaderStart
	return s != 0 && a.provenProcs[taskLifetime{tgid, s}]
}

// eventNsTGID returns the task's tgid in cilock's own pid namespace, the one
// its /proc shows; 0 when the kernel could not read it.
func eventNsTGID(ev *ebpf.Event) uint32 {
	switch {
	case ev.Openat != nil:
		return ev.Openat.NsTGID
	case ev.Execve != nil:
		return ev.Execve.NsTGID
	case ev.FileOp != nil:
		return ev.FileOp.NsTGID
	case ev.Security != nil:
		return ev.Security.NsTGID
	case ev.Write != nil:
		return ev.Write.NsTGID
	case ev.Net != nil:
		return ev.Net.NsTGID
	case ev.Send != nil:
		return ev.Send.NsTGID
	}
	return 0
}

// eventAdmissionFlags returns the header's admission bits.
func eventAdmissionFlags(ev *ebpf.Event) ebpf.HeaderFlags {
	switch {
	case ev.Openat != nil:
		return ev.Openat.Admission
	case ev.Execve != nil:
		return ev.Execve.Admission
	case ev.FileOp != nil:
		return ev.FileOp.Admission
	case ev.Security != nil:
		return ev.Security.Admission
	case ev.Write != nil:
		return ev.Write.Admission
	case ev.Net != nil:
		return ev.Net.Admission
	case ev.Send != nil:
		return ev.Send.Admission
	}
	return 0
}

// setEventAdmissionFlags writes the header's admission bits on ev.
func setEventAdmissionFlags(ev *ebpf.Event, f ebpf.HeaderFlags) {
	switch {
	case ev.Openat != nil:
		ev.Openat.Admission = f
	case ev.Execve != nil:
		ev.Execve.Admission = f
	case ev.FileOp != nil:
		ev.FileOp.Admission = f
	case ev.Security != nil:
		ev.Security.Admission = f
	case ev.Write != nil:
		ev.Write.Admission = f
	case ev.Net != nil:
		ev.Net.Admission = f
	case ev.Send != nil:
		ev.Send.Admission = f
	}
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

// admit dispatches ev in arrival order: proven when its header carries the
// kernel's lineage bit or comes from a process one proved, flagged
// HdrUnproven otherwise, whatever pid numbers userspace has seen. It reports
// false when dispatch does (the trace is stopping); ev is then counted as
// rejected.
func (a *eventAdmission) admit(ev *ebpf.Event, dispatch func(*ebpf.Event) bool) bool {
	pid, tgid, ppid, ok := eventTask(ev)
	if !ok {
		return true // no task: nothing the dispatcher records
	}
	// The cwd snapshot is taken while the task is alive, for either kind.
	a.watched.addTask(pid, tgid, ppid, eventNsTGID(ev))
	lineage := eventAdmissionFlags(ev).Lineage()
	if !lineage && !a.provenByLifetime(ev, tgid) {
		return a.admitUnproven(ev, dispatch)
	}
	if lineage {
		if s := eventLifetime(ev).LeaderStart; s != 0 {
			a.provenProcs[taskLifetime{tgid, s}] = true
		}
	}
	if !dispatch(ev) {
		a.reject(ev) // the trace stopped before recording it
		return false
	}
	if lineage {
		a.lineageEvents++
	} else {
		a.lifetimeEvents++
	}
	return true
}

// admitUnproven dispatches ev flagged: HdrUnproven on the event, so the
// dispatcher marks the process record, plus the counters.
func (a *eventAdmission) admitUnproven(ev *ebpf.Event, dispatch func(*ebpf.Event) bool) bool {
	setEventAdmissionFlags(ev, eventAdmissionFlags(ev)|ebpf.HdrUnproven)
	if !dispatch(ev) {
		a.reject(ev)
		return false
	}
	_, tgid, _, _ := eventTask(ev)
	a.heuristicEvents++
	a.groupOnly[tgid] = true
	return true
}

func (a *eventAdmission) reject(ev *ebpf.Event) {
	a.rejected++
	if ev.Execve != nil {
		a.execsRejected++
	}
}

// has reports whether pid is in the watched set.
func (w *watchedSet) has(pid uint32) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.pid[pid]
}
