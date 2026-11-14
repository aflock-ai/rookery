// jade:ring local
// Copyright 2026 TestifySec, Inc.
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
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// gnulib's getcwd-path-max configure test builds a chain of "confdir3"
// directories past PATH_MAX and removes it again: 1,309 rmdirs on every
// coreutils build (tracerbench cmplt, 2026-11-02), none of which the kernel
// name walk can name (KNAME_DEPTH 64; no name that long fits a path), so
// every coreutils trace was files-incomplete on path-name-unproven alone.
// A successful rmdir removes an empty directory: no file's bytes, read or
// written, go with it. Cole's decision (2026-11-02): it is counted
// (ebpfUnnamedRmdirs) and is no files gap. Any other unnamed operation, an
// unlink of a file included, still is.

const atRemoveDir = 0x200

func unnamedOp(op, flags uint32, ret int32) ebpf.FileOpEvent {
	return ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: op, Flags: flags, Ret: ret,
		Path: "confdir3"}
}

func filesCoverage(p *ptraceContext) *TraceCoverage {
	return deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFNamesUnverified: p.ebpfNamesUnverified, EBPFUnnamedRmdirs: p.ebpfUnnamedRmdirs,
			OpenWitnessAttached: true, Capture: observedReceipts()}})
}

func TestEBPFUnnamedRmdirIsCountedNotAFilesGap(t *testing.T) {
	p := newEBPFPctx()
	for i := 0; i < 1309; i++ {
		ev := unnamedOp(ebpf.EVT_UNLINKAT, atRemoveDir, 0)
		recordEBPFFileOp(p, &ev)
	}
	if p.ebpfUnnamedRmdirs != 1309 || p.ebpfNamesUnverified != 0 {
		t.Fatalf("unnamed rmdirs %d, unverified %d; want 1309 and 0", p.ebpfUnnamedRmdirs, p.ebpfNamesUnverified)
	}
	if rec, ok := p.processes[7]; ok && rec.FileOps != nil && len(rec.FileOps.Deletes) != 0 {
		t.Fatalf("an unnamed rmdir was recorded under the user string: %+v", rec.FileOps.Deletes)
	}
	if c := filesCoverage(p); !c.Dimensions.Files.Complete {
		t.Fatalf("files incomplete on unnamed rmdirs alone: %v", c.Dimensions.Files.Gaps)
	}
}

// The adversarial side: an unnamed unlink of a regular file, a rename, a
// chmod, and an unnamed op the kernel refused (a failed rmdir is dropped as
// every refused op is, and counts as neither) keep their meaning; each
// unnamed successful non-rmdir still makes files incomplete.
func TestEBPFUnnamedOpsOtherThanRmdirStillBlockFilesComplete(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ev    ebpf.FileOpEvent
		unver uint64
	}{
		{"unlink of a file", unnamedOp(ebpf.EVT_UNLINKAT, 0, 0), 1},
		{"rename", unnamedOp(ebpf.EVT_RENAMEAT, 0, 0), 1},
		{"rename with the rmdir flag bit", unnamedOp(ebpf.EVT_RENAMEAT, atRemoveDir, 0), 1},
		{"chmod", unnamedOp(ebpf.EVT_FCHMODAT, 0, 0), 1},
		{"chmod with the rmdir flag bit", unnamedOp(ebpf.EVT_FCHMODAT, atRemoveDir, 0), 1},
		{"link", unnamedOp(ebpf.EVT_LINKAT, atRemoveDir, 0), 1},
		{"failed rmdir", unnamedOp(ebpf.EVT_UNLINKAT, atRemoveDir, -39 /* ENOTEMPTY */), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newEBPFPctx()
			ev := tc.ev
			recordEBPFFileOp(p, &ev)
			if p.ebpfNamesUnverified != tc.unver || p.ebpfUnnamedRmdirs != 0 {
				t.Fatalf("unverified %d, unnamed rmdirs %d; want %d and 0", p.ebpfNamesUnverified, p.ebpfUnnamedRmdirs, tc.unver)
			}
			c := filesCoverage(p)
			if blocks := slices.Contains(c.Dimensions.Files.Gaps, GapPathNameUnproven); blocks != (tc.unver > 0) {
				t.Fatalf("path-name-unproven in files gaps = %v, want %v (gaps %v)", blocks, tc.unver > 0, c.Dimensions.Files.Gaps)
			}
		})
	}
}

// A named rmdir is recorded as before; the counter is for unnamed ones only.
func TestEBPFNamedRmdirIsRecordedNotCounted(t *testing.T) {
	p := newEBPFPctx()
	ev := unnamedOp(ebpf.EVT_UNLINKAT, atRemoveDir, 0)
	ev.Path, ev.KName = "/w/d", ebpf.KNamePath
	recordEBPFFileOp(p, &ev)
	if p.ebpfUnnamedRmdirs != 0 || len(p.processes[7].FileOps.Deletes) != 1 {
		t.Fatalf("named rmdir: counted %d, deletes %+v", p.ebpfUnnamedRmdirs, p.processes[7].FileOps.Deletes)
	}
}
