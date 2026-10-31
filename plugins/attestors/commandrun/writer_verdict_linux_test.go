// jade:ring local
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
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// The verdict truth table: an unhashed read is build-written only when the
// ledger's snapshot at the open was CREATED_NOW or CLEAN_AT_OPEN, the final
// ledger entry is present and clean, and the ledger was healthy for the
// whole trace. Every other combination leaves the read a gap; a lookup
// error or an unhealthy ledger voids the verdict (counted, fails closed).
func TestApplyWriterVerdicts_TruthTable(t *testing.T) {
	type final struct {
		present, clean bool
		err            error
	}
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	off := ebpf.WritersCapture{Mode: ebpf.WritersModeOff, Reason: "fentry/security_file_receive: not attached"}
	for _, c := range []struct {
		name  string
		state uint8
		cap   ebpf.WritersCapture
		final final
		// want is the tally the read lands in, and built says whether the
		// reason gained the build-written prefix.
		want  string
		built bool
	}{
		{"created, final clean", ebpf.WriterStateCreatedNow, on, final{true, true, nil}, "BuildWritten", true},
		{"clean at open, final clean", ebpf.WriterStateCleanAtOpen, on, final{true, true, nil}, "BuildWritten", true},
		{"created, tainted later", ebpf.WriterStateCreatedNow, on, final{true, false, nil}, "TaintedLater", false},
		{"clean at open, tainted later", ebpf.WriterStateCleanAtOpen, on, final{true, false, nil}, "TaintedLater", false},
		{"created, entry gone", ebpf.WriterStateCreatedNow, on, final{false, false, nil}, "Absent", false},
		{"created, lookup failed", ebpf.WriterStateCreatedNow, on, final{false, false, errors.New("map closed")}, "Voided", false},
		{"created, ledger off", ebpf.WriterStateCreatedNow, off, final{true, true, nil}, "Voided", false},
		{"clean at open, ledger off", ebpf.WriterStateCleanAtOpen, off, final{true, true, nil}, "Voided", false},
		{"tainted at open", ebpf.WriterStateTaintedAtOpen, on, final{true, true, nil}, "TaintedAtOpen", false},
		{"absent at open", ebpf.WriterStateAbsent, on, final{true, true, nil}, "Absent", false},
		{"unsupported fs", ebpf.WriterStateUnsupportedFS, on, final{true, true, nil}, "UnsupportedFS", false},
		{"stacked open", ebpf.WriterStateMulti, on, final{true, true, nil}, "Multi", false},
		{"no snapshot", ebpf.WriterStateNone, on, final{true, true, nil}, "Absent", false},
		{"ledger full", ebpf.WriterStateLedgerFull, on, final{true, true, nil}, "Absent", false},
		{"non-regular", ebpf.WriterStateNonRegular, on, final{true, true, nil}, "Absent", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			looked := 0
			lookup := func(dev, ino uint64, gen uint32) (bool, bool, error) {
				looked++
				if dev != 0x801 || ino != 42 || gen != 7 {
					t.Errorf("lookup key = %x/%d/%d, want the open's identity", dev, ino, gen)
				}
				return c.final.present, c.final.clean, c.final.err
			}
			procs := map[int]*ProcessInfo{7: {UnhashedOpens: []UnhashedOpen{{
				Path: "/root/.cache/go-build/ab/abcd-d", Reason: reasonFanotifyAuthoritative + ": no fd",
				writer: writerSnapshot{state: c.state, id: fileID{dev: 0x801, ino: 42, gen: 7}},
			}}}}
			d := applyWriterVerdicts(procs, c.cap, lookup)
			got := map[string]uint64{
				"BuildWritten": d.BuildWritten, "TaintedLater": d.TaintedLater, "TaintedAtOpen": d.TaintedAtOpen,
				"Absent": d.Absent, "UnsupportedFS": d.UnsupportedFS, "Multi": d.Multi, "Voided": d.VoidedAtVerdict,
			}
			for k, v := range got {
				if (k == c.want) != (v == 1) {
					t.Errorf("%s = %d (want %s = 1, others 0): %+v", k, v, c.want, d)
				}
			}
			u := procs[7].UnhashedOpens[0]
			if u.writer.credited != c.built {
				t.Errorf("credited = %v, want %v", u.writer.credited, c.built)
			}
			if u.writer.voided != (c.want == "Voided") {
				t.Errorf("voided = %v, want %v", u.writer.voided, c.want == "Voided")
			}
			if d.Voided != 0 {
				t.Errorf("Voided = %d before the merge; it is counted after it", d.Voided)
			}
			if strings.HasPrefix(u.Reason, reasonBuildWritten) {
				t.Errorf("reason %q renamed before the fanotify merge", u.Reason)
			}
			marked, voided := markBuildWrittenOpens([]ProcessInfo{*procs[7]})
			if (marked == 1) != c.built || (voided == 1) != (c.want == "Voided") {
				t.Errorf("markBuildWrittenOpens = %d, %d; want built %v, voided %v", marked, voided, c.built, c.want == "Voided")
			}
			candidate := c.state == ebpf.WriterStateCreatedNow || c.state == ebpf.WriterStateCleanAtOpen
			if wantLookups := 0; candidate && c.cap.Mode == ebpf.WritersModeBornLedger {
				wantLookups = 1
				if looked != wantLookups {
					t.Errorf("lookups = %d, want %d", looked, wantLookups)
				}
			} else if looked != 0 {
				t.Errorf("lookups = %d for a read that cannot be credited", looked)
			}
			if d.Mode != c.cap.Mode || d.Reason != c.cap.Reason {
				t.Errorf("mode/reason = %q/%q, want the capture's", d.Mode, d.Reason)
			}
		})
	}
}

// The capture's counters and hook misses are copied into the diagnostics
// whole, so the census can read them without the tracer's process.
func TestApplyWriterVerdicts_CopiesCapture(t *testing.T) {
	cap := ebpf.WritersCapture{
		Mode: ebpf.WritersModeOff, Reason: "recursion_misses not reported by this kernel",
		HookMisses: map[string]uint64{"fentry/security_file_open": 2}, Overflow: 1, Births: 5, EExist: 1,
		TaintOpen: 3, TaintRecv: 1, TaintTrunc: 1, RaceTaint: 1, LineageMiss: 4, TaintPerm: 6, TaintIoctl: 7,
	}
	d := applyWriterVerdicts(nil, cap, nil)
	if d.HookMisses["fentry/security_file_open"] != 2 || d.BornOverflow != 1 || d.Births != 5 || d.ReusedKeys != 1 ||
		d.TaintOpens != 3 || d.TaintReceives != 1 || d.TaintTruncates != 1 || d.RaceTaints != 1 || d.LineageMisses != 4 ||
		d.TaintPermissions != 6 || d.TaintIoctls != 7 {
		t.Fatalf("diagnostics = %+v, want every capture counter", d)
	}
}

// One UnhashedOpen stands for every open of its path by its process
// (recordEBPFOpenat keeps one per path). It can be credited only when every
// one of those opens was creditable on the same inode: an outsider that
// renames its own file over the path the build created makes the build's
// next open of the path read another inode, and the entry must not keep the
// first open's CREATED_NOW.
func TestRecordEBPFOpenat_DedupKeepsTheWeakerWriterSnapshot(t *testing.T) {
	open := func(pctx *ptraceContext, state uint8, ino uint64) {
		ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: "/work/out.bin", Dev: 0x801, Ino: ino, Gen: 1, WriterState: state}
		recordEBPFOpenat(pctx, ev, fanotifyAuthoritativeResult(ev.Path))
	}
	for _, c := range []struct {
		name          string
		first, second uint8
		ino2          uint64
		want          uint8
	}{
		{"same inode, both creditable", ebpf.WriterStateCreatedNow, ebpf.WriterStateCleanAtOpen, 42, ebpf.WriterStateCreatedNow},
		{"renamed over: another inode, absent", ebpf.WriterStateCreatedNow, ebpf.WriterStateAbsent, 43, ebpf.WriterStateAbsent},
		{"renamed over: another inode, also born", ebpf.WriterStateCreatedNow, ebpf.WriterStateCleanAtOpen, 43, ebpf.WriterStateAbsent},
		{"same inode, tainted at the second open", ebpf.WriterStateCleanAtOpen, ebpf.WriterStateTaintedAtOpen, 42, ebpf.WriterStateTaintedAtOpen},
		{"first open uncreditable stays so", ebpf.WriterStateAbsent, ebpf.WriterStateCreatedNow, 42, ebpf.WriterStateAbsent},
		{"second open unsupported", ebpf.WriterStateCreatedNow, ebpf.WriterStateUnsupportedFS, 42, ebpf.WriterStateUnsupportedFS},
	} {
		t.Run(c.name, func(t *testing.T) {
			pctx := newDigestTestContext(t)
			open(pctx, c.first, 42)
			open(pctx, c.second, c.ino2)
			procs := pctx.procInfoArray()
			if len(procs) != 1 || len(procs[0].UnhashedOpens) != 1 {
				t.Fatalf("want one deduplicated entry: %+v", procs)
			}
			if got := procs[0].UnhashedOpens[0].writer.state; got != c.want {
				t.Fatalf("merged writer state = %d, want %d", got, c.want)
			}
		})
	}
}

// The verdict reads the ledger under the key the open names: BornGen, which
// is Gen, or 0 where the ledger keyed the inode without a generation
// (BORN_KEY_NOGEN). Asked under Gen instead, a nogen entry is never found
// (every such read lands Absent), and a gen-keyed entry is read under a key
// the ledger never wrote.
func TestRecordEBPFOpenat_VerdictReadsTheLedgerUnderBornGen(t *testing.T) {
	for _, c := range []struct {
		name         string
		gen, bornGen uint32
	}{
		{"keyed without a generation", 0x5eed1234, 0},
		{"keyed by its generation", 0x5eed1234, 0x5eed1234},
	} {
		t.Run(c.name, func(t *testing.T) {
			pctx := newDigestTestContext(t)
			ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: "/work/out.bin", Dev: 0x801, Ino: 42,
				Gen: c.gen, BornGen: c.bornGen, WriterState: ebpf.WriterStateCreatedNow}
			recordEBPFOpenat(pctx, ev, fanotifyAuthoritativeResult(ev.Path))
			var asked []uint32
			d := applyWriterVerdicts(pctx.processes,
				ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true},
				func(dev, ino uint64, gen uint32) (bool, bool, error) {
					asked = append(asked, gen)
					return gen == c.bornGen, true, nil
				})
			if len(asked) != 1 || asked[0] != c.bornGen {
				t.Fatalf("the ledger was asked under gen %#x, want BornGen %#x", asked, c.bornGen)
			}
			if d.BuildWritten != 1 {
				t.Fatalf("BuildWritten = %d, want 1 (diagnostics %+v)", d.BuildWritten, d)
			}
		})
	}
}

// The merge's mirrored state codes are the ebpf package's.
func TestWriterSnapshotStatesMirrorEBPF(t *testing.T) {
	if writerStateCreatedNow != ebpf.WriterStateCreatedNow || writerStateCleanAtOpen != ebpf.WriterStateCleanAtOpen || writerStateAbsent != ebpf.WriterStateAbsent {
		t.Fatalf("writer_verdict.go state codes drifted from ebpf.WriterState*: %d %d %d", writerStateCreatedNow, writerStateCleanAtOpen, writerStateAbsent)
	}
}
