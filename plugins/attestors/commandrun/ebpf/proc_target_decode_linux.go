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
	"encoding/binary"
	"fmt"
)

const (
	// proc_target_event: hdr(56) + ino(8) + dev(4) + gen(4) + tid(4) + tgid(4)
	// + ns(4) + reader_ns(4) + start(8) + name(32).
	procTargetEventSize = cilockHdrSize + 8 + 4 + 4 + 4 + 4 + 4 + 4 + 8 + procNameLen
	procNameLen         = 32
	// proc_rename_event: hdr(56) + tid(4) + tgid(4) + flags(4) + pad(4) + comm(16).
	procRenameEventSize = cilockHdrSize + 4 + 4 + 4 + 4 + taskCommLen

	// procRenameProgram is the kprobe on __set_task_comm.
	procRenameProgram = "kprobe_set_task_comm"
	// ProcRenameSymbol is the function every rename of a task's name ends in.
	ProcRenameSymbol = "__set_task_comm"

	// proc_rename_event.flags.
	procRenameCallerWatched = 1
	procRenameTargetWatched = 2

	// proc_stats slots (PS_* in openat_kprobe.bpf.c).
	procStatTargets     = 0
	procStatUnresolved  = 1
	procStatAttempts    = 2
	procStatRenames     = 3
	procStatRenameTries = 4
	procStatSlots       = 8
	procStatsMap        = "proc_stats"
)

func decodeProcTargetEvent(raw []byte) (*ProcTargetEvent, error) {
	if len(raw) < procTargetEventSize {
		return nil, fmt.Errorf("proc target event too short: %d < %d", len(raw), procTargetEventSize)
	}
	const inoOff = cilockHdrSize
	const devOff = inoOff + 8
	const genOff = devOff + 4
	const tidOff = genOff + 4
	const tgidOff = tidOff + 4
	const nsOff = tgidOff + 4
	const readerOff = nsOff + 4
	const startOff = readerOff + 4
	const nameOff = startOff + 8
	return &ProcTargetEvent{
		EventHeader: decodeEventHeader(raw),
		Ino:         binary.LittleEndian.Uint64(raw[inoOff:]),
		Dev:         userDev(binary.LittleEndian.Uint32(raw[devOff:])),
		Gen:         binary.LittleEndian.Uint32(raw[genOff:]),
		Tid:         binary.LittleEndian.Uint32(raw[tidOff:]),
		TGID:        binary.LittleEndian.Uint32(raw[tgidOff:]),
		Ns:          binary.LittleEndian.Uint32(raw[nsOff:]),
		ReaderNs:    binary.LittleEndian.Uint32(raw[readerOff:]),
		Start:       binary.LittleEndian.Uint64(raw[startOff:]),
		Name:        readCStr(raw[nameOff : nameOff+procNameLen]),
	}, nil
}

func decodeProcRenameEvent(raw []byte) (*ProcRenameEvent, error) {
	if len(raw) < procRenameEventSize {
		return nil, fmt.Errorf("proc rename event too short: %d < %d", len(raw), procRenameEventSize)
	}
	const tidOff = cilockHdrSize
	const tgidOff = tidOff + 4
	const flagsOff = tgidOff + 4
	const commOff = flagsOff + 4 + 4
	flags := binary.LittleEndian.Uint32(raw[flagsOff:])
	return &ProcRenameEvent{
		EventHeader:   decodeEventHeader(raw),
		Tid:           binary.LittleEndian.Uint32(raw[tidOff:]),
		TGID:          binary.LittleEndian.Uint32(raw[tgidOff:]),
		CallerWatched: flags&procRenameCallerWatched != 0,
		TargetWatched: flags&procRenameTargetWatched != 0,
		Comm:          readCStr(raw[commOff : commOff+taskCommLen]),
	}, nil
}
