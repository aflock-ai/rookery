// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package trfuzz

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The same seed must always produce the same program, or a finding cannot be
// replayed and the held-out seed range means nothing.
func TestGenerateIsDeterministic(t *testing.T) {
	a := mustGenerate(t, 42, GenConfig{MaxOps: 30})
	b := mustGenerate(t, 42, GenConfig{MaxOps: 30})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("seed 42 produced two different programs")
	}
	c := mustGenerate(t, 43, GenConfig{MaxOps: 30})
	if reflect.DeepEqual(a, c) {
		t.Fatalf("seeds 42 and 43 produced the same program")
	}
}

// Over many seeds every op kind must show up, or the campaign silently never
// exercises part of the tracer.
func TestGenerateCoversEveryOpKind(t *testing.T) {
	seen := map[OpKind]bool{}
	for s := int64(0); s < 2000; s++ {
		for _, op := range mustGenerate(t, s, GenConfig{MaxOps: 30}).Flatten() {
			seen[op.Kind] = true
		}
	}
	for _, k := range AllOpKinds {
		if !seen[k] {
			t.Errorf("op kind %s never generated in 2000 seeds", k)
		}
	}
}

// ddmin must shrink a failing op list to the ops the failure needs.
func TestMinimizeFindsTheTwoOpsTheFailureNeeds(t *testing.T) {
	ops := make([]Op, 20)
	for i := range ops {
		ops[i] = Op{Kind: OpRead, Path: string(rune('a' + i))}
	}
	fails := func(sub []Op) bool {
		var hasC, hasP bool
		for _, o := range sub {
			hasC = hasC || o.Path == "c"
			hasP = hasP || o.Path == "p"
		}
		return hasC && hasP
	}
	got := Minimize(ops, fails)
	if len(got) != 2 || got[0].Path != "c" || got[1].Path != "p" {
		t.Fatalf("minimized to %+v, want [c p]", got)
	}
}

// A file the program read whose digest the trace lacks, with no gap that the
// program's ops justify, is a silent miss.
func TestDiffFlagsSilentMaterialMiss(t *testing.T) {
	truth := Truth{Reads: []FileEvent{{Path: "/w/a", SHA256: "aa"}}}
	obs := Observed{Materials: map[string][]string{}}
	f := Diff(truth, obs, []Op{{Kind: OpRead, Path: "/w/a"}})
	if len(f) != 1 || f[0].Kind != FindingMaterialMissing {
		t.Fatalf("findings %+v, want one %s", f, FindingMaterialMissing)
	}
}

// opens-unhashed on a plain write-then-read is the #17394 shape: the gap is
// declared but nothing the program did justifies it, so it is a finding.
func TestDiffFlagsUnjustifiedGap(t *testing.T) {
	truth := Truth{Reads: []FileEvent{{Path: "/w/a", SHA256: "aa"}}}
	obs := Observed{Materials: map[string][]string{}, Gaps: []string{"opens-unhashed"}}
	ops := []Op{{Kind: OpWrite, Path: "/w/a"}, {Kind: OpRead, Path: "/w/a"}}
	f := Diff(truth, obs, ops)
	kinds := make([]FindingKind, 0, len(f))
	for _, x := range f {
		kinds = append(kinds, x.Kind)
	}
	want := []FindingKind{FindingMaterialMissing, FindingUnjustifiedGap}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("finding kinds %v, want %v", kinds, want)
	}
}

// cilock may record a workspace file relative to the working directory while
// the harness records it absolute. Normalizing must make them the same key,
// or every file looks missing and the fixed arm drowns in false positives.
func TestNormalizeJoinsRelativePathsToWorkdir(t *testing.T) {
	obs := Observed{
		Materials: map[string][]string{"dep.so": {"aa"}, "/etc/hosts": {"hh"}},
		Execs:     map[string][]string{"./b.sh": {"bb"}},
	}
	n := Normalize(obs, "/work")
	if got := n.Materials["/work/dep.so"]; len(got) != 1 || got[0] != "aa" {
		t.Errorf("/work/dep.so = %v, want [aa]", got)
	}
	if got := n.Materials["/etc/hosts"]; len(got) != 1 {
		t.Errorf("absolute path lost: %v", n.Materials)
	}
	if got := n.Execs["/work/b.sh"]; len(got) != 1 {
		t.Errorf("/work/b.sh = %v", n.Execs)
	}
}

// With no written files recorded anywhere, the write tap was not active, and a
// write the trace cannot show is not a tracer miss we can judge.
func TestDiffSkipsWritesWhenTraceRecordsNoWrites(t *testing.T) {
	truth := Truth{Writes: []FileEvent{{Path: "/w/out", SHA256: "oo"}}}
	obs := Observed{Materials: map[string][]string{}, WritesRecorded: 0}
	if f := Diff(truth, obs, []Op{{Kind: OpWrite, Path: "/w/out"}}); len(f) != 0 {
		t.Fatalf("findings %+v, want none with the write tap inactive", f)
	}
	obs.WritesRecorded = 1
	f := Diff(truth, obs, []Op{{Kind: OpWrite, Path: "/w/out"}})
	if len(f) != 1 || f[0].Kind != FindingWriteMissing {
		t.Fatalf("findings %+v, want write-missing once the tap recorded writes", f)
	}
}

// A loss gap with no missing truth file is benign (a /proc read's
// opens-unhashed on a faithful binary) and must not be a finding, or the
// held-out false-positive rate is nonzero for the wrong reason.
func TestDiffBenignGapAloneIsNotAFinding(t *testing.T) {
	truth := Truth{Reads: []FileEvent{{Path: "/w/a", SHA256: "aa"}}}
	obs := Observed{Materials: map[string][]string{"/w/a": {"aa"}}, Gaps: []string{"opens-unhashed"}}
	f := Diff(truth, obs, []Op{{Kind: OpRead, Path: "/w/a"}})
	if len(f) != 0 {
		t.Fatalf("findings %+v, want none: every truth file is recorded, the gap lost nothing", f)
	}
}

// An io_uring read under ptrace is a known, declared blind spot: excused.
func TestDiffExcusesJustifiedGap(t *testing.T) {
	truth := Truth{Reads: []FileEvent{{Path: "/w/a", SHA256: "aa", Via: ViaIOUring}}}
	obs := Observed{Backend: "ptrace+seccomp", Materials: map[string][]string{}, Gaps: []string{"io-uring-untraced"}}
	f := Diff(truth, obs, []Op{{Kind: OpRead, Path: "/w/a", Via: ViaIOUring}})
	if len(f) != 0 {
		t.Fatalf("findings %+v, want none", f)
	}
}

// An exec whose program digest is missing is the #17398 shape.
func TestDiffFlagsUndigestedExec(t *testing.T) {
	truth := Truth{Execs: []FileEvent{{Path: "/w/s.sh", SHA256: "ss"}}}
	obs := Observed{Execs: map[string][]string{"/w/s.sh": {""}}, Gaps: []string{"execs-undigested"}}
	f := Diff(truth, obs, []Op{{Kind: OpExecScript, Path: "/w/s.sh"}})
	if len(f) == 0 || f[0].Kind != FindingExecUndigested {
		t.Fatalf("findings %+v, want %s first", f, FindingExecUndigested)
	}
}

// ParseObserved must read a real v0.2 attestation shape: interned tables, a
// process that opened a file, and fanotify-only digests, all resolved.
func TestParseObservedResolvesInternedTables(t *testing.T) {
	doc := []byte(`{
      "_meta":{"version":"v0.2"},
      "summary":{"coverage":{"backend":"ebpf","gaps":[{"kind":"opens-unhashed","count":1}]},
                 "fanotifyOnlyDigests":{"dep.so":"ff"}},
      "digests":[{"digests":{"sha256":"aa"}}],
      "paths":["/w/main.c","dep.so"],
      "comms":["cc"],
      "processes":[{"execPathId":-1,"programDigestId":-1,"openedFiles":[{"pathId":0,"digestId":0}]}]
    }`)
	obs, err := ParseObserved(doc)
	if err != nil {
		t.Fatal(err)
	}
	if got := obs.Materials["/w/main.c"]; len(got) != 1 || got[0] != "aa" {
		t.Errorf("main.c materials = %v, want [aa]", got)
	}
	if got := obs.Materials["dep.so"]; len(got) != 1 || got[0] != "ff" {
		t.Errorf("dep.so (fanotify-only) materials = %v, want [ff]", got)
	}
	if obs.Backend != "ebpf" || len(obs.Gaps) != 1 || obs.Gaps[0] != "opens-unhashed" {
		t.Errorf("backend/gaps = %q/%v", obs.Backend, obs.Gaps)
	}
}

// ParseObserved must refuse an unreadable document rather than return an empty
// Observed that the oracle would read as "the tracer recorded nothing".
func TestParseObservedRefusesGarbage(t *testing.T) {
	if _, err := ParseObserved([]byte(`{"nope":true}`)); err == nil {
		t.Fatal("want an error for a document with no processes array")
	}
}

// End to end on the #17394 shape: a container build wrote dep.so then read it,
// the trace kept no digest for the read and declared opens-unhashed. Parsing
// that attestation and diffing against the recorded truth must surface both
// the missing material and the unjustified gap.
func TestOracleCatches17394Shape(t *testing.T) {
	att := []byte(`{
      "summary":{"coverage":{"backend":"ebpf","gaps":[{"kind":"opens-unhashed","count":3}]}},
      "digests":[],
      "paths":["dep.so"],
      "comms":["sh"],
      "processes":[{"execPathId":-1,"programDigestId":-1,"openedFiles":[{"pathId":0,"digestId":-1}]}]
    }`)
	obs, err := ParseObserved(att)
	if err != nil {
		t.Fatal(err)
	}
	truth := Truth{
		Writes: []FileEvent{{Path: "dep.so", SHA256: "d5"}},
		Reads:  []FileEvent{{Path: "dep.so", SHA256: "d5"}},
	}
	ops := []Op{{Kind: OpWrite, Path: "dep.so"}, {Kind: OpRead, Path: "dep.so"}}
	fs := Diff(truth, obs, ops)
	kinds := make([]FindingKind, 0, len(fs))
	for _, f := range fs {
		kinds = append(kinds, f.Kind)
	}
	hasMat, hasGap := false, false
	for _, k := range kinds {
		hasMat = hasMat || k == FindingMaterialMissing
		hasGap = hasGap || k == FindingUnjustifiedGap
	}
	if !hasMat || !hasGap {
		t.Fatalf("finding kinds %v, want both material-missing and unjustified-gap", kinds)
	}
}

// End to end on the #17398 shape: an overlay #! exec whose program digest the
// trace withheld, declaring execs-undigested. The exec gap is justified by the
// exec op, but the missing digest is still the finding.
func TestOracleCatches17398Shape(t *testing.T) {
	att := []byte(`{
      "summary":{"coverage":{"backend":"ebpf","gaps":[{"kind":"execs-undigested","count":1}]}},
      "digests":[],
      "paths":["build.sh"],
      "comms":["sh"],
      "processes":[{"execPathId":0,"programDigestId":-1}]
    }`)
	obs, err := ParseObserved(att)
	if err != nil {
		t.Fatal(err)
	}
	truth := Truth{Execs: []FileEvent{{Path: "build.sh", SHA256: "bb"}}}
	f := Diff(truth, obs, []Op{{Kind: OpExecScript, Path: "build.sh"}})
	if len(f) != 1 || f[0].Kind != FindingExecUndigested {
		t.Fatalf("findings %+v, want exactly one exec-undigested", f)
	}
}

// Codex #17538 r1: a write must be satisfied by a recorded WRITE. A read of the
// same path and bytes in openedFiles proves nothing about the write, so once the
// write tap is active a write absent from writtenFiles is still a finding.
func TestDiffWriteNotSatisfiedByARead(t *testing.T) {
	truth := Truth{Writes: []FileEvent{{Path: "/w/out", SHA256: "oo"}}}
	obs := Observed{
		Materials:      map[string][]string{"/w/out": {"oo"}},
		Writes:         map[string][]string{"/w/other": {"zz"}},
		WritesRecorded: 1,
	}
	f := Diff(truth, obs, []Op{{Kind: OpWrite, Path: "/w/out"}})
	if len(f) != 1 || f[0].Kind != FindingWriteMissing {
		t.Fatalf("findings %+v, want write-missing: only a read of /w/out was recorded", f)
	}
}

// Codex #17538 r1: an omitted or null digest reference is not index 0. If the
// first digest in the table happens to be the expected content, a process
// whose reference is missing must still read as undigested.
func TestParseObservedMissingDigestRefIsUndigested(t *testing.T) {
	for _, tc := range []struct{ name, proc string }{
		{"omitted", `{"execPathId":0,"openedFiles":[{"pathId":1}]}`},
		{"null", `{"execPathId":0,"programDigestId":null,"openedFiles":[{"pathId":1,"digestId":null}]}`},
		{"minus-one", `{"execPathId":0,"programDigestId":-1,"openedFiles":[{"pathId":1,"digestId":-1}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := []byte(`{"digests":[{"digests":{"sha256":"aa"}}],"paths":["/w/s.sh","/w/a"],"processes":[` + tc.proc + `]}`)
			obs, err := ParseObserved(doc)
			if err != nil {
				t.Fatal(err)
			}
			truth := Truth{Execs: []FileEvent{{Path: "/w/s.sh", SHA256: "aa"}}, Reads: []FileEvent{{Path: "/w/a", SHA256: "aa"}}}
			f := Diff(truth, obs, []Op{{Kind: OpExecScript, Path: "/w/s.sh"}, {Kind: OpRead, Path: "/w/a"}})
			kinds := map[FindingKind]bool{}
			for _, x := range f {
				kinds[x.Kind] = true
			}
			if !kinds[FindingExecUndigested] || !kinds[FindingMaterialMissing] {
				t.Fatalf("findings %+v, want exec-undigested and material-missing for a missing digest reference", f)
			}
		})
	}
}

// A file reached through a bind mount, an overlay or a chroot has more than
// one name. The tracer may record either; the digest must still match.
func TestDiffAcceptsAnAliasWithTheRightDigest(t *testing.T) {
	truth := Truth{Reads: []FileEvent{{Path: "/w/bind/f", Aliases: []string{"/w/src/f"}, SHA256: "aa"}}}
	ok := Observed{Materials: map[string][]string{"/w/src/f": {"aa"}}}
	if f := Diff(truth, ok, []Op{{Kind: OpBindMount, Path: "/w/bind/f"}}); len(f) != 0 {
		t.Fatalf("findings %+v, want none: the alias carries the digest", f)
	}
	wrong := Observed{Materials: map[string][]string{"/w/src/f": {"bb"}}}
	if f := Diff(truth, wrong, []Op{{Kind: OpBindMount, Path: "/w/bind/f"}}); len(f) != 1 {
		t.Fatalf("findings %+v, want material-missing: the alias has another digest", f)
	}
}

// Coverage counts only ops that ran as named: a skipped op (refused by the
// environment) or a fallback (io_uring run as read(2)) did not exercise its
// tracer surface, and counting it would overstate what the campaign covered.
func TestExercisedCountsOnlyOpsThatRanAsNamed(t *testing.T) {
	got := Exercised([]Op{
		{Kind: OpRead},
		{Kind: OpOverlay, Skipped: "mount: operation not permitted"},
		{Kind: OpIOUringRead, Fallback: "io_uring not wired"},
		{Kind: OpRead},
	})
	if got[OpRead] != 2 || got[OpOverlay] != 0 || got[OpIOUringRead] != 0 {
		t.Fatalf("Exercised = %v", got)
	}
}

// Codex #17538 r2: the io_uring excuse belongs to the read event, not the path.
// A plain read of a path that another op touched through io_uring is not
// excused by io-uring-untraced.
func TestDiffIOUringExcuseIsPerEvent(t *testing.T) {
	truth := Truth{Reads: []FileEvent{{Path: "/w/a", SHA256: "aa", Via: ViaSyscall}}}
	obs := Observed{Backend: "ptrace+seccomp", Materials: map[string][]string{}, Gaps: []string{"io-uring-untraced"}}
	ops := []Op{{Kind: OpIOUringWrite, Path: "/w/a", Via: ViaIOUring}, {Kind: OpRead, Path: "/w/a"}}
	f := Diff(truth, obs, ops)
	if len(f) == 0 || f[0].Kind != FindingMaterialMissing {
		t.Fatalf("findings %+v, want material-missing: the read itself was a plain syscall", f)
	}
}

// Codex #17538 r2: the judge may be given a relative -ws; recorded relative
// paths must still land on the absolute names the harness records.
func TestNormalizeMakesWorkdirAbsolute(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	n := Normalize(Observed{Materials: map[string][]string{"f": {"aa"}}}, "work")
	if got := n.Materials[filepath.Join(wd, "work", "f")]; len(got) != 1 {
		t.Fatalf("materials %v, want %s/work/f", n.Materials, wd)
	}
}

// An io_uring op that ran as an ordinary syscall (Fallback) cannot justify the
// io-uring-untraced gap; neither can a skipped exec justify execs-undigested.
func TestGapNotJustifiedByOpsThatDidNotRunAsNamed(t *testing.T) {
	truth := Truth{Reads: []FileEvent{{Path: "/w/a", SHA256: "aa"}}}
	obs := Observed{Materials: map[string][]string{}, Gaps: []string{"io-uring-untraced"}}
	ops := []Op{{Kind: OpIOUringRead, Path: "/w/a", Via: ViaIOUring, Fallback: "io_uring not wired"}}
	kinds := map[FindingKind]bool{}
	for _, f := range Diff(truth, obs, ops) {
		kinds[f.Kind] = true
	}
	if !kinds[FindingMaterialMissing] || !kinds[FindingUnjustifiedGap] {
		t.Fatalf("kinds %v, want material-missing and unjustified-gap", kinds)
	}
}

// A campaign that has already found bugs behind some op kinds excludes them,
// so a new bug in the other kinds is not masked by a known one in the same
// program. Excluded kinds never appear; the rest still all do.
func TestGenerateExcludesKinds(t *testing.T) {
	ex := []OpKind{OpThreadReadDAG, OpForkNS, OpBindMount, OpExecThenDel, OpChroot, OpOverlay}
	skip := map[OpKind]bool{}
	for _, k := range ex {
		skip[k] = true
	}
	seen := map[OpKind]bool{}
	for s := int64(0); s < 2000; s++ {
		for _, op := range mustGenerate(t, s, GenConfig{MaxOps: 30, Exclude: ex}).Flatten() {
			if skip[op.Kind] {
				t.Fatalf("seed %d generated excluded kind %s", s, op.Kind)
			}
			seen[op.Kind] = true
		}
	}
	for _, k := range AllOpKinds {
		if !skip[k] && !seen[k] {
			t.Errorf("kind %s never generated with the exclusion", k)
		}
	}
}

// Codex #17538 r3: an empty or null record must not parse as a run with empty
// truth, or a wrong -truth file judges as a clean run.
func TestUnmarshalRecordRefusesEmpty(t *testing.T) {
	for _, in := range []string{`{}`, `null`, `{"seed":1}`, `{"truth":{},"effectiveOps":null}`, `{"truth":null,"effectiveOps":[{"Kind":"read"}]}`, `{"truth":{},"effectiveOps":[]}`} {
		if _, err := UnmarshalRecord([]byte(in)); err == nil {
			t.Errorf("UnmarshalRecord(%s) = nil error, want refusal", in)
		}
	}
	b, err := MarshalRecord(7, Truth{}, []Op{{Kind: OpRead, Path: "/w/a"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalRecord(b); err != nil {
		t.Fatalf("a real record was refused: %v", err)
	}
}

func mustGenerate(t *testing.T, seed int64, cfg GenConfig) Program {
	t.Helper()
	p, err := Generate(seed, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Codex #17538 r7: excluding every kind leaves nothing to draw. That is a
// configuration error, never a panic (and never an empty program judged clean).
func TestGenerateRefusesAnEmptyDraw(t *testing.T) {
	if _, err := Generate(1, GenConfig{MaxOps: 1, Exclude: AllOpKinds}); err == nil {
		t.Fatal("Generate with every kind excluded: want an error")
	}
}
