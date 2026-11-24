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

package commandrun

import (
	"slices"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// A /proc/<n>/comm path names a task by a number that means one task in one
// pid namespace and another in the next, so nothing in the path says whose
// file it is. The eBPF tracer records, for each procfs pid inode an open
// reached, the task the kernel resolved at open (ProcTarget), and each rename
// of a task's name after its exec (ProcRename): comm is 15 bytes a task sets
// for itself (prctl PR_SET_NAME) or another task sets by writing /proc/<n>/comm,
// and reads back from the same file with no file between. diagnostics.capture.proc
// carries both; a reader places a /proc entry on them only when the matching
// Observed flag holds.

// Caps bound what the records keep. Past one the Observed flag turns false: a
// list that stopped growing is no inventory.
const (
	maxProcTargets = 1 << 16
	maxProcRenames = 1 << 12
)

// ProcDiagnostics is diagnostics.capture.proc.
type ProcDiagnostics struct {
	// TargetsObserved says every procfs pid inode a build task opened has an
	// entry in Targets (the ring dropped none, the cap held), except one the
	// kernel answered two ways (TargetConflicts).
	TargetsObserved bool `json:"targetsObserved,omitempty"`
	// Targets has one entry per procfs pid inode, sorted by (dev, ino).
	Targets         []ProcTarget `json:"targets,omitempty"`
	TargetConflicts uint64       `json:"targetConflicts,omitempty"`
	// RenamesObserved says the rename probe attached, ran on every call and
	// the ring dropped none, so Renames is every rename a build task made or
	// suffered.
	RenamesObserved bool `json:"renamesObserved,omitempty"`
	// Renames are the renames that are not an exec's, in the order seen.
	Renames []ProcRename `json:"renames,omitempty"`
}

// ProcTarget is the task a procfs pid inode belongs to, as the kernel
// resolved it when a build task opened the file. Dev is stat(2)'s encoding.
// Tid and TGID are the pid's number and its task's tgid in the initial pid
// namespace; TGID 0 means the kernel found no task, and nothing is placed on
// it. Ns is the pid namespace the procfs mount shows (an inode number).
type ProcTarget struct {
	Dev  uint64 `json:"dev"`
	Ino  uint64 `json:"ino"`
	Gen  uint32 `json:"gen,omitempty"`
	Tid  uint32 `json:"tid"`
	TGID uint32 `json:"tgid"`
	Ns   uint32 `json:"ns"`
	// Start is the start time (ns since boot) of the task's thread group
	// leader: (TGID, Start) names one process for the whole boot, a bare number
	// does not after the process is reaped. Name is the dentry's own name; it
	// must equal the path's last component for the path to name the file the
	// kernel opened (a bind mount can put another procfs file at a path).
	Start uint64 `json:"start,string"`
	Name  string `json:"name"`
}

// ProcRename is one rename of a task's name after its exec: the renamed task's
// number and tgid in the initial pid namespace, and the tgid of the task that
// made the call (By), which is the same process for a prctl.
type ProcRename struct {
	Tid  uint32 `json:"tid"`
	TGID uint32 `json:"tgid"`
	By   uint32 `json:"by"`
}

type procKey struct {
	dev, ino uint64
	gen      uint32
}

// procRecords is what the dispatcher collects. The ptraceContext lock guards it.
type procRecords struct {
	targets   map[procKey]ProcTarget
	conflict  map[procKey]bool
	overflow  bool
	renames   []ProcRename
	renameCap bool
	// targetsSeen and renamesSeen count every record received, before the
	// dedup that keeps one entry per inode: the kernel-side counts they must equal.
	targetsSeen, renamesSeen uint64
}

// noteTarget files one resolution. An inode the kernel answered two different
// ways is dropped for good: nothing says which answer a given read had.
func (p *procRecords) noteTarget(ev *ebpf.ProcTargetEvent) {
	p.targetsSeen++
	k := procKey{ev.Dev, ev.Ino, ev.Gen}
	t := ProcTarget{Dev: ev.Dev, Ino: ev.Ino, Gen: ev.Gen, Tid: ev.Tid, TGID: ev.TGID, Ns: ev.Ns, Start: ev.Start, Name: ev.Name}
	if p.conflict[k] {
		return
	}
	if old, ok := p.targets[k]; ok {
		if old != t {
			delete(p.targets, k)
			if p.conflict == nil {
				p.conflict = map[procKey]bool{}
			}
			p.conflict[k] = true
		}
		return
	}
	if len(p.targets)+len(p.conflict) >= maxProcTargets {
		p.overflow = true
		return
	}
	if p.targets == nil {
		p.targets = map[procKey]ProcTarget{}
	}
	p.targets[k] = t
}

func (p *procRecords) noteRename(ev *ebpf.ProcRenameEvent) {
	p.renamesSeen++
	if len(p.renames) >= maxProcRenames {
		p.renameCap = true
		return
	}
	p.renames = append(p.renames, ProcRename{Tid: ev.Tid, TGID: ev.TGID, By: ev.EventHeader.TGID})
}

// diagnostics builds diagnostics.capture.proc from the records and what the
// tracer measured; nil when the object had no proc records at all.
func (p *procRecords) diagnostics(c ebpf.ProcCapture) *ProcDiagnostics {
	if c.Unread != "" {
		return nil
	}
	d := &ProcDiagnostics{
		TargetsObserved: c.TargetsObserved && !p.overflow && p.targetsSeen == c.Targets,
		RenamesObserved: c.RenamesObserved && !p.renameCap && p.renamesSeen == c.Renames,
		TargetConflicts: uint64(len(p.conflict)),
		Renames:         slices.Clone(p.renames),
	}
	for _, t := range p.targets {
		d.Targets = append(d.Targets, t)
	}
	slices.SortFunc(d.Targets, func(a, b ProcTarget) int {
		switch {
		case a.Dev != b.Dev:
			return cmpU64(a.Dev, b.Dev)
		case a.Ino != b.Ino:
			return cmpU64(a.Ino, b.Ino)
		}
		return cmpU64(uint64(a.Gen), uint64(b.Gen))
	})
	return d
}

func cmpU64(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
