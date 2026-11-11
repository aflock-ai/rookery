// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

package main

// The session-shaped test object for items (b), (c) and (d), written with
// cilium/ebpf's asm package so the harness needs no clang. It has the shape
// section 2.2 of the design proposes: session_cfg[slot], session_rings (an
// array of ring buffers), and per-slot per-CPU drop counters.

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

const (
	maxSessions   = 64
	sessionRingSz = 1 << 20
	recordBytes   = 64
)

// session_cfg value: u32 root_tgid, u32 enabled, u64 mask.
const cfgValueSize = 16

func sessionMaps(innerRing uint32) map[string]*ebpf.MapSpec {
	return map[string]*ebpf.MapSpec{
		"session_cfg": {Name: "session_cfg", Type: ebpf.Array, KeySize: 4, ValueSize: cfgValueSize, MaxEntries: maxSessions},
		"session_rings": {Name: "session_rings", Type: ebpf.ArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: maxSessions,
			InnerMap: &ebpf.MapSpec{Name: "ring_tmpl", Type: ebpf.RingBuf, MaxEntries: innerRing}},
		"session_drops": {Name: "session_drops", Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: maxSessions},
		"direct_ring":   {Name: "direct_ring", Type: ebpf.RingBuf, MaxEntries: innerRing},
	}
}

// filterOnCfg0: R6 = tgid; exits unless session_cfg[0].root_tgid == tgid.
// Leaves R7 = session_cfg[0].mask.
func filterOnCfg0() asm.Instructions {
	return asm.Instructions{
		asm.FnGetCurrentPidTgid.Call(),
		asm.RSh.Imm(asm.R0, 32),
		asm.Mov.Reg(asm.R6, asm.R0),
		asm.StoreImm(asm.RFP, -8, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference("session_cfg"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),
		asm.LoadMem(asm.R1, asm.R0, 0, asm.Word),
		asm.JNE.Reg(asm.R1, asm.R6, "exit"),
		asm.LoadMem(asm.R7, asm.R0, 8, asm.DWord),
	}
}

// emitInto reserves recordBytes in the ring map in R1, writes the tgid (R6)
// and the slot, submits; on reserve failure counts a drop for slot.
func emitInto(slot int, sfx string) asm.Instructions { return emitIntoFlags(slot, sfx, 0) }

// emitIntoFlags is emitInto with bpf_ringbuf_submit flags (2 = BPF_RB_FORCE_WAKEUP).
func emitIntoFlags(slot int, sfx string, flags int32) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Imm(asm.R2, recordBytes),
		asm.Mov.Imm(asm.R3, 0),
		asm.FnRingbufReserve.Call(),
		asm.JEq.Imm(asm.R0, 0, "drop"+sfx),
		asm.StoreMem(asm.R0, 0, asm.R6, asm.Word),
		asm.StoreImm(asm.R0, 4, int64(slot), asm.Word),
		asm.Mov.Reg(asm.R1, asm.R0),
		asm.Mov.Imm(asm.R2, flags),
		asm.FnRingbufSubmit.Call(),
		asm.Ja.Label("done" + sfx),
		asm.StoreImm(asm.RFP, -16, int64(slot), asm.Word).WithSymbol("drop" + sfx),
		asm.LoadMapPtr(asm.R1, 0).WithReference("session_drops"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -16),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"+sfx),
		asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord),
		asm.Add.Imm(asm.R1, 1),
		asm.StoreMem(asm.R0, 0, asm.R1, asm.DWord),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("done" + sfx),
	}
}

// lookupSlotRing: R1 = session_rings[slot] or jump to skip.
func lookupSlotRing(slot int, skip string) asm.Instructions {
	return asm.Instructions{
		asm.StoreImm(asm.RFP, -12, int64(slot), asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference("session_rings"),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -12),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, skip),
		asm.Mov.Reg(asm.R1, asm.R0),
	}
}

func exitBlock() asm.Instructions {
	return asm.Instructions{asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"), asm.Return()}
}

// sessionProg: the slot-0 session program (b, d): filter, map-in-map, emit.
func sessionProg() asm.Instructions {
	var in asm.Instructions
	in = append(in, filterOnCfg0()...)
	in = append(in, lookupSlotRing(0, "exit")...)
	in = append(in, emitInto(0, "0")...)
	in = append(in, exitBlock()...)
	return in
}

func noopProg() asm.Instructions {
	return asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
}

// Bench variants (c).
func benchFilterOnly() asm.Instructions {
	in := filterOnCfg0()
	return append(in, exitBlock()...)
}

func benchDirect(flags int32) asm.Instructions {
	in := filterOnCfg0()
	in = append(in, asm.LoadMapPtr(asm.R1, 0).WithReference("direct_ring"))
	in = append(in, emitIntoFlags(0, "0", flags)...)
	return append(in, exitBlock()...)
}

func benchMapInMap(flags int32) asm.Instructions {
	in := filterOnCfg0()
	in = append(in, lookupSlotRing(0, "exit")...)
	in = append(in, emitIntoFlags(0, "0", flags)...)
	return append(in, exitBlock()...)
}

// benchMaskLoop is the per-bit loop, unrolled: for each bit of the mask in
// R7, lowest first, write the event once into that slot's ring; stop as soon
// as no higher bit is set.
func benchMaskLoop(flags int32) asm.Instructions {
	in := filterOnCfg0()
	for b := 0; b < maxSessions; b++ {
		sfx := fmt.Sprint(b)
		next := "next" + sfx
		in = append(in,
			asm.Mov.Reg(asm.R1, asm.R7),
			asm.RSh.Imm(asm.R1, int32(b)),
			asm.And.Imm(asm.R1, 1),
			asm.JEq.Imm(asm.R1, 0, next),
		)
		in = append(in, lookupSlotRing(b, next)...)
		in = append(in, emitIntoFlags(b, sfx, flags)...)
		if b < maxSessions-1 {
			in = append(in,
				asm.Mov.Reg(asm.R1, asm.R7).WithSymbol(next),
				asm.RSh.Imm(asm.R1, int32(b+1)),
				asm.JEq.Imm(asm.R1, 0, "exit"),
			)
		} else {
			in = append(in, asm.Mov.Imm(asm.R0, 0).WithSymbol(next))
		}
	}
	return append(in, exitBlock()...)
}

func tracingSpec(name string, at ebpf.AttachType, target string, insns asm.Instructions) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{Name: name, Type: ebpf.Tracing, AttachType: at, AttachTo: target,
		License: "GPL", Instructions: insns}
}

// extraTargets are the additional trampolines (d) holds, so the release path
// has many fentry/fexit links like the real tracer (~115), not one.
var extraTargets = []string{
	"vfs_read", "vfs_write", "security_file_open", "filp_close", "do_unlinkat",
	"vfs_getattr", "do_renameat2", "vfs_fsync_range",
}
