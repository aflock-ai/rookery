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

package commandrun

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// A read the ledger proved build-written is recorded, with its reason kept
// behind the build-written prefix, and counted apart from opens-unhashed:
// its bytes are the build's own, so it is not a read of package bytes.
func TestCountUnhashedOpens_BuildWrittenCountedApart(t *testing.T) {
	procs := []ProcessInfo{{UnhashedOpens: []UnhashedOpen{
		{Path: "/proc/1/cgroup", Reason: reasonPseudoFS + " (proc)"},
		{Path: "/root/.cache/go-build/ab/abcd-d", Reason: reasonBuildWritten + ": fanotify-authoritative: no fd"},
		{Path: "/work/x", Reason: "fanotify-authoritative: x"},
	}}}
	total, pseudo, built := countUnhashedOpens(procs)
	if total != 1 || pseudo != 1 || built != 1 {
		t.Fatalf("countUnhashedOpens = %d, %d, %d; want 1 counted, 1 pseudo-filesystem, 1 build-written", total, pseudo, built)
	}
}

// A credited open still unhashed after the fanotify merge gets the prefix
// once; one the merge promoted (gone from UnhashedOpens) needs none. A
// voided open is the writers-unproven gap only while it is still unhashed:
// one the merge promoted to a digest is evidence, not a gap.
func TestMarkBuildWrittenOpens(t *testing.T) {
	procs := []ProcessInfo{{UnhashedOpens: []UnhashedOpen{
		{Path: "/a", Reason: "x", writer: writerSnapshot{credited: true}},
		{Path: "/b", Reason: "y"},
		{Path: "/c", Reason: "z", writer: writerSnapshot{voided: true}},
	}}}
	if n, v := markBuildWrittenOpens(procs); n != 1 || v != 1 {
		t.Fatalf("marked %d, voided %d; want 1, 1", n, v)
	}
	if n, v := markBuildWrittenOpens(procs); n != 0 || v != 1 {
		t.Fatalf("marked again %d, voided %d; want 0, 1", n, v)
	}
	promoted := []ProcessInfo{{UnhashedOpens: []UnhashedOpen{{Path: "/b", Reason: "y"}}}}
	if _, v := markBuildWrittenOpens(promoted); v != 0 {
		t.Fatalf("a voided open the merge promoted still counts as a gap: %d", v)
	}
	if got := procs[0].UnhashedOpens[0].Reason; got != reasonBuildWritten+": x" {
		t.Fatalf("reason %q", got)
	}
	if got := procs[0].UnhashedOpens[1].Reason; got != "y" {
		t.Fatalf("uncredited reason changed: %q", got)
	}
}

// writers-unproven is a files gap, emitted only when a verdict was voided
// (the ledger off or unhealthy while a read it would have credited exists),
// with the voided count. A healthy ledger with no voided read adds no gap,
// and a trace with no ledger record at all (an older producer, ptrace) adds
// none either.
func TestWritersUnprovenGap(t *testing.T) {
	base := TraceDiagnostics{EBPFSendHookAttached: true}
	derive := func(d TraceDiagnostics) *TraceCoverage {
		return deriveTraceCoverage(traceCoverageInput{
			Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive}, Diagnostics: d,
		})
	}
	find := func(c *TraceCoverage) (TraceGap, bool) {
		for _, g := range c.Gaps {
			if g.Kind == GapWritersUnproven {
				return g, true
			}
		}
		return TraceGap{}, false
	}
	if _, ok := find(derive(base)); ok {
		t.Fatalf("no ledger record, yet %s emitted", GapWritersUnproven)
	}
	healthy := base
	healthy.Capture = &CaptureDiagnostics{Writers: &WritersDiagnostics{Mode: "born-ledger", BuildWritten: 3}}
	if _, ok := find(derive(healthy)); ok {
		t.Fatalf("healthy ledger with no voided read, yet %s emitted", GapWritersUnproven)
	}
	voided := base
	voided.Capture = &CaptureDiagnostics{Writers: &WritersDiagnostics{Mode: "off", Reason: "fentry/security_path_truncate: not attached", Voided: 7}}
	c := derive(voided)
	g, ok := find(c)
	if !ok || g.Count != 7 {
		t.Fatalf("voided ledger: gap = %+v, %v; want %s count 7", g, ok, GapWritersUnproven)
	}
	if c.Dimensions.Files.Complete || !slices.Contains(c.Dimensions.Files.Gaps, GapWritersUnproven) {
		t.Errorf("files = %+v, want incomplete with %s", c.Dimensions.Files, GapWritersUnproven)
	}
	if !c.Dimensions.Exec.Complete || slices.Contains(c.Dimensions.Network.Gaps, GapWritersUnproven) {
		t.Errorf("exec/network = %+v / %+v, want exec complete and network untouched: a writer verdict is about file bytes only",
			c.Dimensions.Exec, c.Dimensions.Network)
	}
	if e, ok := gapDimensionTable[GapWritersUnproven]; !ok || !slices.Equal(e.dims, dimsFiles) {
		t.Errorf("gapDimensionTable[%s] = %+v, want files", GapWritersUnproven, e)
	}
}

// diagnostics.capture.writers is the attested record of the ledger: its
// mode, why it is off, each hook's miss count and the verdict tallies. The
// whole capture object is absent when no tracer wrote it.
func TestWritersDiagnosticsJSONShape(t *testing.T) {
	d := TraceDiagnostics{Capture: &CaptureDiagnostics{Writers: &WritersDiagnostics{
		Mode: "born-ledger", MissesMeasured: true,
		HookMisses:   map[string]uint64{"fentry/security_file_open": 0},
		Births:       12,
		BuildWritten: 9, TaintedLater: 1, Absent: 2,
	}}}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"capture":{"writers":{`, `"mode":"born-ledger"`, `"missesMeasured":true`,
		`"hookMisses":{"fentry/security_file_open":0}`, `"births":12`, `"buildWritten":9`, `"taintedLater":1`, `"absent":2`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("capture JSON lacks %s: %s", want, b)
		}
	}
	if strings.Contains(string(b), `"reason"`) || strings.Contains(string(b), `"voided"`) {
		t.Errorf("zero fields serialized: %s", b)
	}
	if b, _ := json.Marshal(TraceDiagnostics{}); strings.Contains(string(b), "capture") {
		t.Errorf("empty diagnostics carry a capture object: %s", b)
	}
}

// A credited open names how its credit was decided: by the generation the
// observed write named, or by inode number alone (byNumber, or a lifetime
// with no generation), which a verifier may refuse. An open not credited
// names none, and the field survives the v0.2 wire.
func TestMarkBuildWrittenOpensNamesTheCredit(t *testing.T) {
	gen := writerSnapshot{credited: true, id: fileID{dev: 1, ino: 2, gen: 3}}
	procs := []ProcessInfo{{UnhashedOpens: []UnhashedOpen{
		{Path: "/gen", Reason: "x", writer: gen},
		{Path: "/bynumber", Reason: "x", writer: writerSnapshot{credited: true, byNumber: true, id: fileID{dev: 1, ino: 2, gen: 3}}},
		{Path: "/nogen", Reason: "x", writer: writerSnapshot{credited: true, id: fileID{dev: 1, ino: 2}}},
		{Path: "/opengen", Reason: "x", writer: writerSnapshot{credited: true, id: fileID{dev: 1, ino: 2}, gen: 7}},
		{Path: "/notcredited", Reason: "x"},
	}}}
	markBuildWrittenOpens(procs)
	want := map[string]string{"/gen": writerCreditGeneration, "/bynumber": writerCreditNumber, "/nogen": writerCreditNumber,
		"/opengen": writerCreditGeneration, "/notcredited": ""}
	for _, u := range procs[0].UnhashedOpens {
		if u.WriterCredit != want[u.Path] {
			t.Errorf("%s: writerCredit %q, want %q", u.Path, u.WriterCredit, want[u.Path])
		}
	}
	pred := &V02Predicate{}
	wire := newV02Interner(pred).unhashedOpens(procs[0].UnhashedOpens)
	back := v02Deinterner{p: pred}.unhashedOpens(wire)
	for i, u := range back {
		if u.WriterCredit != procs[0].UnhashedOpens[i].WriterCredit {
			t.Errorf("%s: writerCredit %q after the wire, was %q", u.Path, u.WriterCredit, procs[0].UnhashedOpens[i].WriterCredit)
		}
	}
}
