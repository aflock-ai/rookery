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

// applyWriterVerdicts takes the born ledger's verdict on every unhashed open
// of procs, after the tracee tree is dead and the ring is drained and before
// the programs detach: an open is build-written iff its snapshot at the open
// was CREATED_NOW or CLEAN_AT_OPEN and the ledger's final entry is present
// and clean (lookup) and the ledger was healthy (cap.Mode). The snapshot
// alone would miss a later outside write; the final state alone would credit
// a read of bytes that predate the trace. A lookup error, or a ledger that is
// off, voids the verdict: the read stays a gap and is counted Voided. The
// caller holds the lock over procs. A credited open is marked, not renamed:
// markBuildWrittenOpens writes the reason after the fanotify merge.
func applyWriterVerdicts(procs map[int]*ProcessInfo, cap ebpf.WritersCapture,
	lookup func(dev, ino uint64, gen uint32) (present, clean bool, err error)) *WritersDiagnostics {
	d := &WritersDiagnostics{
		Mode: cap.Mode, Reason: cap.Reason, HookMisses: cap.HookMisses, MissesMeasured: cap.MissesMeasured,
		BornOverflow: cap.Overflow, Births: cap.Births, ReusedKeys: cap.EExist,
		TaintOpens: cap.TaintOpen, TaintReceives: cap.TaintRecv, TaintTruncates: cap.TaintTrunc,
		RaceTaints: cap.RaceTaint, LineageMisses: cap.LineageMiss, TaintPermissions: cap.TaintPerm,
		TaintIoctls: cap.TaintIoctl,
	}
	healthy := cap.Mode == ebpf.WritersModeBornLedger
	for _, p := range procs {
		for i := range p.UnhashedOpens {
			u := &p.UnhashedOpens[i]
			switch u.writer.state {
			case ebpf.WriterStateCreatedNow, ebpf.WriterStateCleanAtOpen:
			case ebpf.WriterStateTaintedAtOpen:
				d.TaintedAtOpen++
				continue
			case ebpf.WriterStateUnsupportedFS:
				d.UnsupportedFS++
				continue
			case ebpf.WriterStateMulti:
				d.Multi++
				continue
			default:
				d.Absent++
				continue
			}
			if !healthy {
				d.VoidedAtVerdict++
				u.writer.voided = true
				continue
			}
			present, clean, err := lookup(u.writer.id.dev, u.writer.id.ino, u.writer.id.gen)
			switch {
			case err != nil:
				d.VoidedAtVerdict++
				u.writer.voided = true
			case !present:
				d.Absent++
			case !clean:
				d.TaintedLater++
			default:
				d.BuildWritten++
				u.writer.credited = true
			}
		}
	}
	return d
}
