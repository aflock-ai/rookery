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
	"errors"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// #15543: an eBPF trace on Debian 12 (6.1) recorded none of the 50 files cat
// opened, and nothing in the summary said so. fanotify hashes every open by
// the build's process group, independently of the tracer's pid filter, so a
// trace that recorded no open while fanotify hashed some for the build lost
// them: coverage must say so.
func TestDeriveTraceCoverage_NoRecordedOpenWhileFanotifySawOpensIsAGap(t *testing.T) {
	for _, backend := range []string{TraceBackendEBPF, TraceBackendPtrace} {
		t.Run(backend, func(t *testing.T) {
			c := deriveTraceCoverage(traceCoverageInput{
				Backend:     backend,
				Fanotify:    fanotifyOutcome{State: fanotifyActive},
				Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, FanotifyOnlyOpens: 50},
			})
			g, ok := gapKinds(c)[GapOpensUnrecorded]
			if !ok || c.Complete {
				t.Fatalf("coverage %+v: want gap %q and complete=false", c, GapOpensUnrecorded)
			}
			if g.Count != 50 {
				t.Errorf("gap count = %d, want 50", g.Count)
			}
		})
	}
}

// A trace that recorded opens is not flagged for the fanotify-only paths
// beside them: under fanotify the eBPF hasher drops an open whose file is
// already gone (a compiler's temporary), so a C build has some. The count
// stays in diagnostics for a verifier to read.
func TestDeriveTraceCoverage_FanotifyOnlyOpensBesideRecordedOpensIsNoGap(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpensRecorded: 12, FanotifyOnlyOpens: 1},
	})
	if _, ok := gapKinds(c)[GapOpensUnrecorded]; ok {
		t.Fatalf("recorded opens must not report %s: %+v", GapOpensUnrecorded, c.Gaps)
	}
	none := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true},
	})
	if _, ok := gapKinds(none)[GapOpensUnrecorded]; ok {
		t.Fatalf("a build that opened nothing must not report %s: %+v", GapOpensUnrecorded, none.Gaps)
	}
}

// fanotify sees the open the kernel makes to exec a program, which no tracer
// records as an open. A program that opens nothing else (a static binary)
// must not read as lost opens, so a fanotify-only digest that is a recorded
// process's program or image digest is not counted. The digest, not the
// path, is compared: the exec names /bin/cat where fanotify reads the link
// /usr/bin/cat on a merged-/usr host.
func TestCountOpens_ExecImagesAreNotUnrecordedOpens(t *testing.T) {
	procs := []ProcessInfo{
		{ProcessID: 10, Program: "/bin/cat", ProgramDigest: sha256Set("aa"), ExeDigest: sha256Set("bb")},
		{ProcessID: 11, OpenedFiles: map[string]cryptoutil.DigestSet{"/w/a": sha256Set("01"), "/w/out": nil},
			UnhashedOpens: []UnhashedOpen{{Path: "/w/gone"}}},
	}
	only := map[string]string{
		"/usr/bin/cat":        "aa",
		"/usr/lib/ld.so":      "bb",
		"/w/f1":               "c1",
		"/w/f2":               "c2",
		"/w/f2-hardlink-copy": "c2",
	}
	recorded, unrecorded := countOpens(procs, only, nil)
	if recorded != 3 {
		t.Errorf("recorded = %d, want 3 (two OpenedFiles entries and one unhashed open)", recorded)
	}
	if unrecorded != 3 {
		t.Errorf("unrecorded = %d, want 3 (the exec images excluded)", unrecorded)
	}
	if r, u := countOpens(nil, nil, nil); r != 0 || u != 0 {
		t.Errorf("empty trace = (%d, %d), want (0, 0)", r, u)
	}
}

func TestZeroDropsGate_NoRecordedOpenWhileFanotifySawOpensFails(t *testing.T) {
	r := &CommandRun{Summary: &TraceSummary{Diagnostics: TraceDiagnostics{FanotifyOnlyOpens: 50}}}
	var zde *ZeroDropsError
	if err := r.zeroDropsGate(); !errors.As(err, &zde) || zde.OpensUnrecorded != 50 {
		t.Fatalf("gate = %v, want a ZeroDropsError with 50 unrecorded opens", err)
	}
	r.Summary.Diagnostics.OpensRecorded = 1
	if err := r.zeroDropsGate(); err != nil {
		t.Fatalf("recorded opens beside fanotify-only ones must pass the gate, got %v", err)
	}
}
