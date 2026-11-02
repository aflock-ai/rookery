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

import "encoding/binary"

// The event header and its decoder carry no build tag so the layout ratchet
// (header_layout_test.go) runs on any host that has the committed objects.

// cilockHdrSize is sizeof(struct cilock_evt_hdr); every event starts with it.
const cilockHdrSize = 56

// HeaderFlags is cilock_evt_hdr.flags: how the kernel decided the emitting
// task belongs to the build. Exactly one bit is set on an event from a
// current object; zero means an object that predates the field.
type HeaderFlags uint32

const (
	// HdrLineage: the task's task_storage.lineage is set, so it descends
	// from cilock by forks the kernel saw happen. No pid number was
	// trusted to decide it.
	HdrLineage HeaderFlags = 1 << 0
	// HdrHeuristic: the task is watched without lineage, matched by pid
	// number (watched_pids) or the ancestor walk. A reused pid number can
	// put an unrelated task here.
	HdrHeuristic HeaderFlags = 1 << 1
	// HdrUnproven is set by userspace, never the kernel: the event was
	// admitted without proven descent (a heuristic match whose parent was
	// never proven), so the record it lands in is marked descentUnproven
	// and kept out of the materials, products and subjects.
	HdrUnproven HeaderFlags = 1 << 31
)

// Unproven reports HdrUnproven.
func (f HeaderFlags) Unproven() bool { return f&HdrUnproven != 0 }

// Lineage reports HdrLineage.
func (f HeaderFlags) Lineage() bool { return f&HdrLineage != 0 }

// Heuristic reports HdrHeuristic.
func (f HeaderFlags) Heuristic() bool { return f&HdrHeuristic != 0 }

// TaskLifetime names the tasks behind an event's pid numbers for their
// lifetimes. A pid, tgid or ppid number is reused once its task is reaped, so
// it names a task only while that task lives; paired with the task's
// start_time (monotonic ns, stamped in copy_process before the task can run,
// never changed afterwards) it names one task for the whole boot (#16198,
// docs/design/planned/ebpf-task-lifetime-id.md). Zero means the kernel could
// not read it, never "the same task".
type TaskLifetime struct {
	// TaskStart is the emitting thread's start_time: (PID, TaskStart).
	TaskStart uint64
	// LeaderStart is its thread group leader's start_time: (TGID, LeaderStart).
	LeaderStart uint64
	// ParentStart is the group leader start_time of the process PPID names,
	// read from the same real_parent as PPID, so the pair cannot name two
	// different parents: (PPID, ParentStart).
	ParentStart uint64
}

// EventHeader is the common 56-byte preamble on every BPF event.
type EventHeader struct {
	EventType uint32
	// Admission is the header's flags word; OpenatEvent.Flags already
	// names the open(2) flags, hence the name.
	Admission   HeaderFlags
	TimestampNs uint64
	PID         uint32
	TGID        uint32
	PPID        uint32
	// NsTGID is TGID in cilock's own pid namespace (the kernel side reads
	// it from the bootstrap sentinel), the namespace fanotify reports pids
	// in; 0 when the kernel side could not read it. TGID is the kernel-global number, which differs from it when
	// cilock runs in a container.
	NsTGID uint32
	TaskLifetime
}

// Byte offsets of struct cilock_evt_hdr's members. header_layout_test.go
// checks them against the committed objects' BTF, so a C layout change that
// would silently shift every decoded field fails a test instead.
const (
	hdrEventTypeOff   = 0
	hdrFlagsOff       = 4
	hdrTimestampNsOff = 8
	hdrPIDOff         = 16
	hdrTGIDOff        = 20
	hdrPPIDOff        = 24
	hdrNsTGIDOff      = 28
	hdrTaskStartOff   = 32
	hdrLeaderStartOff = 40
	hdrParentStartOff = 48
)

func decodeEventHeader(raw []byte) EventHeader {
	return EventHeader{
		EventType:   binary.LittleEndian.Uint32(raw[hdrEventTypeOff:]),
		Admission:   HeaderFlags(binary.LittleEndian.Uint32(raw[hdrFlagsOff:])),
		TimestampNs: binary.LittleEndian.Uint64(raw[hdrTimestampNsOff:]),
		PID:         binary.LittleEndian.Uint32(raw[hdrPIDOff:]),
		TGID:        binary.LittleEndian.Uint32(raw[hdrTGIDOff:]),
		PPID:        binary.LittleEndian.Uint32(raw[hdrPPIDOff:]),
		NsTGID:      binary.LittleEndian.Uint32(raw[hdrNsTGIDOff:]),
		TaskLifetime: TaskLifetime{
			TaskStart:   binary.LittleEndian.Uint64(raw[hdrTaskStartOff:]),
			LeaderStart: binary.LittleEndian.Uint64(raw[hdrLeaderStartOff:]),
			ParentStart: binary.LittleEndian.Uint64(raw[hdrParentStartOff:]),
		},
	}
}

// admission_stats (a per-CPU array of u64) counts what the lineage fork hook
// did; the slot numbers match ADM_* in openat_kprobe.bpf.c. Untagged for the
// same reason as the header: the ratchet checks the objects carry the map.
const (
	admissionStatsMap = "admission_stats"
	admLineageFail    = 0 // a lineage parent's child could not get task storage
	admForksMarked    = 1 // children given lineage at fork
	admForksHeuristic = 2 // children of a watched parent with no lineage
	admissionSlots    = 3
)
