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
	"slices"
	"strings"
	"testing"
	"time"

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
			procs[7].noteWritten(fileID{dev: 0x801, ino: 42, gen: 7}, time.Time{}) // the build's write was seen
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

// One UnhashedOpen stands for every open of its path by its process that
// reached one file, or that cannot be told apart (recordEBPFOpenat). It can
// be credited only when every one of those opens was creditable on the same
// inode: an outsider that renames its own file over the path the build
// created makes the build's next open of the path read another inode, which
// the ledger never saw born (absent), and the entry must not keep the first
// open's CREATED_NOW. Two creditable opens of two files are two entries,
// each judged by its own file (TestTwoFilesUnderANameAreJudgedApart).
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
			pctx.processes[100].noteWritten(fileID{dev: 0x801, ino: 42, gen: c.gen}, time.Time{})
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

// A born, clean inode is build-written only when a traced process was seen
// writing it: a file the build made but whose write no hook saw (a tmpfs the
// build mounted in its own user namespace over a host file of the same name)
// may hold anything. That read stays an unhashed open, counted in
// opens-unhashed (ruling on tracecheck swap-identity, 2026-11-01).
func TestABuildWrittenCreditNeedsAnObservedWrite(t *testing.T) {
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	id := fileID{dev: 0x801, ino: 42, gen: 7}
	clean := func(dev, ino uint64, gen uint32) (bool, bool, error) { return true, true, nil }
	open := func() *ProcessInfo {
		return &ProcessInfo{ProcessID: 7, UnhashedOpens: []UnhashedOpen{{Path: "/w/ns/f", Reason: reasonFanotifyAuthoritative + ": no fd",
			writer: writerSnapshot{state: ebpf.WriterStateCreatedNow, id: id}}}}
	}

	reader := open()
	d := applyWriterVerdicts(map[int]*ProcessInfo{7: reader}, on, clean)
	if reader.UnhashedOpens[0].writer.credited || d.BuildWritten != 0 {
		t.Fatalf("credited with no observed write: credited=%v diagnostics=%+v", reader.UnhashedOpens[0].writer.credited, d)
	}
	markBuildWrittenOpens([]ProcessInfo{*reader})
	if total, _, built := countUnhashedOpens([]ProcessInfo{*reader}); total != 1 || built != 0 {
		t.Fatalf("countUnhashedOpens = %d unhashed, %d build-written; want the read counted as a gap", total, built)
	}

	// Another traced process's observed write of the inode is enough, and the
	// generation the ledger keys by (BornGen, maybe 0) need not match it.
	reader = open()
	reader.UnhashedOpens[0].writer.id.gen = 0
	writer := &ProcessInfo{ProcessID: 8}
	writer.noteWritten(id, time.Time{})
	d = applyWriterVerdicts(map[int]*ProcessInfo{7: reader, 8: writer}, on, clean)
	if !reader.UnhashedOpens[0].writer.credited || d.BuildWritten != 1 {
		t.Fatalf("not credited with the write observed: diagnostics=%+v", d)
	}
	// A write of another inode is not this one's.
	reader = open()
	other := &ProcessInfo{ProcessID: 9}
	other.noteWritten(fileID{dev: 0x801, ino: 43, gen: 7}, time.Time{})
	if d = applyWriterVerdicts(map[int]*ProcessInfo{7: reader, 9: other}, on, clean); d.BuildWritten != 0 {
		t.Fatalf("credited on another inode's write: %+v", d)
	}
}

// An inode number can be reused: the write the build was seen making to one
// lifetime of {dev, ino} is not a write of the next file born under that
// number. With both generations known they must agree; with the open's
// unknown (BornGen 0) the credit stands only while the trace saw one lifetime
// of the number, otherwise the match is ambiguous and the read stays a gap.
func TestABuildWrittenCreditIsForTheWrittenLifetimeOnly(t *testing.T) {
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	clean := func(dev, ino uint64, gen uint32) (bool, bool, error) { return true, true, nil }
	old, nw := fileID{dev: 0x801, ino: 42, gen: 7}, fileID{dev: 0x801, ino: 42, gen: 8}
	credited := func(read fileID, others ...*ProcessInfo) bool {
		t.Helper()
		reader := &ProcessInfo{ProcessID: 1, UnhashedOpens: []UnhashedOpen{{Path: "/w/out", Reason: reasonFanotifyAuthoritative + ": no fd",
			writer: writerSnapshot{state: ebpf.WriterStateCreatedNow, id: read}}}}
		procs := map[int]*ProcessInfo{1: reader}
		for _, o := range others {
			procs[o.ProcessID] = o
		}
		applyWriterVerdicts(procs, on, clean)
		return reader.UnhashedOpens[0].writer.credited
	}
	wrote := func(pid int, id fileID) *ProcessInfo {
		p := &ProcessInfo{ProcessID: pid}
		p.noteWritten(id, time.Time{})
		return p
	}
	// The other lifetime's write does not cover this one.
	if credited(nw, wrote(2, old)) {
		t.Fatal("a read of gen 8 was credited on a write of gen 7")
	}
	if !credited(nw, wrote(2, old), wrote(3, nw)) {
		t.Fatal("a read of gen 8 was not credited with gen 8's write seen")
	}
	// Generation unknown at the open: one lifetime seen, the credit stands;
	// two seen (here through another process's open), it cannot be matched.
	unknown := fileID{dev: 0x801, ino: 42}
	if !credited(unknown, wrote(2, old)) {
		t.Fatal("a nogen read was not credited with the number's one lifetime written")
	}
	sawNew := &ProcessInfo{ProcessID: 4, openOrder: map[string][]openOrder{"/w/out": {{read: true, id: nw}}}}
	if credited(unknown, wrote(2, old), sawNew) {
		t.Fatal("a nogen read was credited although the number had two lifetimes")
	}
}

// A write whose generation was unknown and a read of generation 8: the
// trace saw one lifetime, so the credit stands, but on dev and ino alone, and
// it says so (byNumber) for a reuse the trace did not see by generation to
// undo. A credit matched by generation does not.
func TestACreditOnAnUnknownGenerationWriteIsMarkedByNumber(t *testing.T) {
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	clean := func(dev, ino uint64, gen uint32) (bool, bool, error) { return true, true, nil }
	verdict := func(read, wrote fileID) writerSnapshot {
		r := &ProcessInfo{ProcessID: 1, UnhashedOpens: []UnhashedOpen{{Path: "/w/out", Reason: "x",
			writer: writerSnapshot{state: ebpf.WriterStateCreatedNow, id: read}}}}
		w := &ProcessInfo{ProcessID: 2}
		w.noteWritten(wrote, time.Time{})
		applyWriterVerdicts(map[int]*ProcessInfo{1: r, 2: w}, on, clean)
		return r.UnhashedOpens[0].writer
	}
	if got := verdict(fileID{dev: 1, ino: 42, gen: 8}, fileID{dev: 1, ino: 42}); !got.credited || !got.byNumber {
		t.Fatalf("unknown-generation write: %+v, want credited by number", got)
	}
	if got := verdict(fileID{dev: 1, ino: 42, gen: 8}, fileID{dev: 1, ino: 42, gen: 8}); !got.credited || got.byNumber {
		t.Fatalf("same-generation write: %+v, want credited by generation", got)
	}
}

// The merge's mirrored state codes are the ebpf package's.
func TestWriterSnapshotStatesMirrorEBPF(t *testing.T) {
	if writerStateCreatedNow != ebpf.WriterStateCreatedNow || writerStateCleanAtOpen != ebpf.WriterStateCleanAtOpen || writerStateAbsent != ebpf.WriterStateAbsent {
		t.Fatalf("writer_verdict.go state codes drifted from ebpf.WriterState*: %d %d %d", writerStateCreatedNow, writerStateCleanAtOpen, writerStateAbsent)
	}
}

// ext4 is keyed in the ledger without a generation (BornGen 0), yet the open
// itself carries its inode's generation (OpenatEvent.Gen), and ext4 hands a
// freed number to the next file at once: a build that creates, writes, reads
// back and unlinks one file after another reads many lifetimes of one number.
// Each read is of the lifetime its open names, so the write that covers it is
// that lifetime's, however many others the trace saw; a write of another
// lifetime does not. Taking BornGen 0 for an unknown generation failed every
// such read closed (kernel matrix, TestWriterIdentity g and j, #16924).
func TestANogenKeyedReadIsMatchedByItsOwnGeneration(t *testing.T) {
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	clean := func(dev, ino uint64, gen uint32) (bool, bool, error) {
		if gen != 0 {
			t.Errorf("ledger asked under gen %d, want the nogen key 0", gen)
		}
		return true, true, nil
	}
	gen7, gen8 := fileID{dev: 0x801, ino: 42, gen: 7}, fileID{dev: 0x801, ino: 42, gen: 8}
	verdict := func(openGen uint32, wrote ...fileID) writerSnapshot {
		t.Helper()
		pctx := newDigestTestContext(t)
		ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: "/work/r1", Dev: 0x801, Ino: 42,
			Gen: openGen, BornGen: 0, WriterState: ebpf.WriterStateCreatedNow}
		recordEBPFOpenat(pctx, ev, fanotifyAuthoritativeResult(ev.Path))
		for _, id := range wrote {
			pctx.processes[100].noteWritten(id, time.Time{})
		}
		applyWriterVerdicts(pctx.processes, on, clean)
		return pctx.processes[100].UnhashedOpens[0].writer
	}
	// Both lifetimes written, as in a create/write/unlink loop.
	if got := verdict(8, gen7, gen8); !got.credited || got.byNumber {
		t.Fatalf("read of gen 8, gens 7 and 8 written: %+v, want credited by generation", got)
	}
	if got := verdict(8, gen7); got.credited {
		t.Fatalf("read of gen 8 credited on gen 7's write: %+v", got)
	}
	// The open's generation unknown as well: still ambiguous, a gap.
	if got := verdict(0, gen7, gen8); got.credited {
		t.Fatalf("read of an unknown generation credited with two lifetimes written: %+v", got)
	}

	// fanotify's witness that the number was reused voids a credit that
	// stood on dev and ino alone, not one matched by the open's generation.
	reuse := fanotifyReuse{numbers: map[[2]uint64]bool{{0x801, 42}: true}}
	for _, c := range []struct {
		name string
		w    writerSnapshot
		void bool
	}{
		{"matched by the open's generation", writerSnapshot{state: ebpf.WriterStateCreatedNow, id: fileID{dev: 0x801, ino: 42}, gen: 8, credited: true}, false},
		{"no generation anywhere", writerSnapshot{state: ebpf.WriterStateCreatedNow, id: fileID{dev: 0x801, ino: 42}, credited: true}, true},
		{"matched by number", writerSnapshot{state: ebpf.WriterStateCreatedNow, id: fileID{dev: 0x801, ino: 42}, gen: 8, credited: true, byNumber: true}, true},
	} {
		p := &ProcessInfo{UnhashedOpens: []UnhashedOpen{{Path: "/work/r1", writer: c.w}}}
		voidAmbiguousWriterCredits(p, nil, reuse)
		if got := p.UnhashedOpens[0].writer; got.voided != c.void || got.credited == c.void {
			t.Errorf("%s: %+v, want voided %v", c.name, got, c.void)
		}
	}
}

// Two opens of one path by one process that reached two files (cargo's
// .global-cache-journal, created, written and unlinked twice by one cargo in
// t1-make/t02 of training run main-1109) were one entry, whose one ledger view
// could speak for neither file, so a read of nothing but the build's own
// writes stayed a gap. Each file is now an entry of its own, judged by its own
// ledger key and its own observed writes. Two lifetimes of one ext4 number
// share the nogen key, and every outside write to any inode that bore the
// number taints that key for the rest of the trace (born_on_open: "it never
// clears it"), so its clean answer holds for both.
//
// From the attacker's side: an outsider's write to either file, a lifetime no
// traced write covers, or a file the ledger never saw born leaves a gap; a
// view the ledger could not vouch for merges into the entry and takes it
// down; and a name reopened on file after file stops splitting at
// maxWriterViewsPerPath, its last entry uncreditable.
func TestTwoFilesUnderANameAreJudgedApart(t *testing.T) {
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	type open struct {
		ino   uint64
		gen   uint32
		state uint8
	}
	run := func(opens []open, clean bool, wrote ...fileID) []bool {
		t.Helper()
		pctx := newDigestTestContext(t)
		for _, o := range opens {
			ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: "/work/.global-cache-journal", Dev: 0x801, Ino: o.ino,
				Gen: o.gen, BornGen: 0, WriterState: o.state}
			recordEBPFOpenat(pctx, ev, fanotifyAuthoritativeResult(ev.Path))
		}
		for _, id := range wrote {
			pctx.processes[100].noteWritten(id, time.Time{})
		}
		applyWriterVerdicts(pctx.processes, on, func(uint64, uint64, uint32) (bool, bool, error) { return true, clean, nil })
		credited := make([]bool, 0, len(pctx.processes[100].UnhashedOpens))
		for _, u := range pctx.processes[100].UnhashedOpens {
			credited = append(credited, u.writer.credited)
		}
		return credited
	}
	created, cleanAt := ebpf.WriterStateCreatedNow, ebpf.WriterStateCleanAtOpen
	gen7, gen8, other := fileID{dev: 0x801, ino: 42, gen: 7}, fileID{dev: 0x801, ino: 42, gen: 8}, fileID{dev: 0x801, ino: 43, gen: 3}
	for _, c := range []struct {
		name  string
		opens []open
		clean bool
		wrote []fileID
		want  []bool
	}{
		{"one number reused, both lifetimes written", []open{{42, 7, created}, {42, 8, created}}, true, []fileID{gen7, gen8}, []bool{true, true}},
		{"two numbers, both written", []open{{42, 7, created}, {43, 3, created}}, true, []fileID{gen7, other}, []bool{true, true}},
		{"each file opened twice", []open{{42, 7, created}, {42, 7, cleanAt}, {42, 8, created}, {42, 8, cleanAt}}, true, []fileID{gen7, gen8}, []bool{true, true}},
		{"an outsider wrote one of them: the key is tainted", []open{{42, 7, created}, {42, 8, created}}, false, []fileID{gen7, gen8}, []bool{false, false}},
		{"no traced write of the second lifetime", []open{{42, 7, created}, {42, 8, created}}, true, []fileID{gen7}, []bool{true, false}},
		{"the second open tainted at open", []open{{42, 7, created}, {42, 8, ebpf.WriterStateTaintedAtOpen}}, true, []fileID{gen7, gen8}, []bool{false}},
		{"an outsider's file renamed over the name", []open{{42, 7, created}, {43, 3, ebpf.WriterStateAbsent}}, true, []fileID{gen7}, []bool{false}},
		{"a later open of the first file tainted", []open{{42, 7, created}, {42, 8, created}, {42, 7, ebpf.WriterStateTaintedAtOpen}}, true, []fileID{gen7, gen8}, []bool{false, true}},
		{"generations unknown: the lifetimes cannot be told apart", []open{{42, 0, created}, {42, 0, created}}, true, []fileID{gen7, gen8}, []bool{false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := run(c.opens, c.clean, c.wrote...); !slices.Equal(got, c.want) {
				t.Fatalf("credited per entry = %v, want %v", got, c.want)
			}
		})
	}

	many := make([]open, 0, maxWriterViewsPerPath+3)
	wrote := make([]fileID, 0, maxWriterViewsPerPath+3)
	for i := range maxWriterViewsPerPath + 3 {
		many = append(many, open{42, uint32(10 + i), created})
		wrote = append(wrote, fileID{dev: 0x801, ino: 42, gen: uint32(10 + i)})
	}
	got := run(many, true, wrote...)
	if len(got) != maxWriterViewsPerPath || slices.Contains(got[:len(got)-1], false) || got[len(got)-1] {
		t.Fatalf("credited per entry = %v, want %d entries, all but the last credited", got, maxWriterViewsPerPath)
	}
}
