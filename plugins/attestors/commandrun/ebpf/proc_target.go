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

package ebpf

// The two records here name tasks by the kernel's own resolution, not by a
// number read out of a path. A /proc/<n>/ path means one task in one pid
// namespace and another in the next; the kernel fixed which at open, and
// that is what ProcTargetEvent carries (openat_kprobe.bpf.c, proc_target_emit).

// ProcTargetEvent is one open of a procfs file that belongs to a task. The
// header is the opening task's. Dev (stat(2) encoding), Ino and Gen
// name the procfs inode, which keeps one struct pid for its whole life, so
// every open, read and write through it has the same answer.
type ProcTargetEvent struct {
	EventHeader
	Ino uint64
	Dev uint64
	Gen uint32
	// Tid is the pid's number in the initial pid namespace.
	Tid uint32
	// TGID is the tgid, there, of the task attached to that pid; 0 when
	// none is (the task is gone) or the kernel layout could not be read: a
	// reader places nothing on 0.
	TGID uint32
	// Ns is the inode number of the pid namespace the procfs mount shows,
	// ReaderNs of the opening task's own; 0 where unread.
	Ns       uint32
	ReaderNs uint32
	// Start is the start time (ns since boot) of that task's thread group
	// leader, which with TGID names one process for the whole boot; 0 where
	// unread. Name is the opened dentry's own name: the file a path ends in
	// is the file the kernel opened only if this equals the path's last component
	// (a bind mount can put another procfs file at a path).
	Start uint64
	Name  string
}

// ProcRenameEvent is one rename of a task's name that is not an exec's (an
// exec's name is the image's basename, already a recorded path). The header
// is the caller's. Tid and TGID are the renamed task's, in the initial pid
// namespace; Comm is the new name.
type ProcRenameEvent struct {
	EventHeader
	Tid           uint32
	TGID          uint32
	CallerWatched bool
	TargetWatched bool
	Comm          string
}

// ProcCapture is what the tracer measured about /proc resolution and task
// renames over the run. A reader places a /proc entry on the records only
// when the matching Observed is true: a record the ring refused, a hook that
// did not attach and a probe that missed a run each leave a hole the records
// cannot show.
type ProcCapture struct {
	// TargetsObserved: the object carries the procfs target records, its
	// counters were read, and the ring refused none of them.
	TargetsObserved bool
	// RenamesObserved: the __set_task_comm probe attached, its counters were
	// read, the ring refused no record, and the probe missed no run.
	RenamesObserved bool
	// Targets, Unresolved and Drops are the target records the ring took,
	// of those the ones with no task behind the pid, and the ones it refused.
	Targets, Unresolved, TargetDrops uint64
	// Renames and RenameDrops are the rename records taken and refused.
	Renames, RenameDrops uint64
	// Attempts is the target records the emitter sent (taken plus refused); the
	// ring-refused count is Attempts - Targets.
	Attempts uint64
	// RenameMisses is the probe's skipped runs (ProbesMissed).
	RenameMisses uint64
	// Unread says why a counter map could not be read; the Observed flags
	// are then false.
	Unread string
}
