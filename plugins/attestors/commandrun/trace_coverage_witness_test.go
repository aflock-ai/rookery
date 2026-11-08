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
	"strings"
	"testing"
)

// The open witness turns opens the eBPF tracer has no probe for (open(2),
// creat(2), compat, io_uring) into gaps with a count, and its absence into a
// gap of its own: a trace that could not count them never reads as complete.
func TestDeriveTraceCoverage_OpenWitness(t *testing.T) {
	type want struct {
		unrecorded, ioUring uint64 // 0: the gap is absent
		unwitnessed         bool
		detail              []string // substrings of the opens-unrecorded detail
	}
	for _, tc := range []struct {
		name string
		d    TraceDiagnostics
		want want
	}{
		{"witness unrecorded only", TraceDiagnostics{OpenWitnessAttached: true, OpensRecorded: 4, OpenWitnessUnrecorded: 2},
			want{unrecorded: 2, detail: []string{"2 opens the kernel's security_file_open witnessed"}}},
		{"fanotify-only and witness add into one gap", TraceDiagnostics{OpenWitnessAttached: true, FanotifyOnlyOpens: 3, OpenWitnessUnrecorded: 2},
			want{unrecorded: 5, detail: []string{"3 files fanotify hashed", "2 opens the kernel's security_file_open witnessed"}}},
		{"fanotify-only alone keeps its detail", TraceDiagnostics{OpenWitnessAttached: true, FanotifyOnlyOpens: 3},
			want{unrecorded: 3, detail: []string{"3 files fanotify hashed"}}},
		{"witness not attached", TraceDiagnostics{OpensRecorded: 4},
			want{unwitnessed: true}},
		{"io worker opens", TraceDiagnostics{OpenWitnessAttached: true, OpensRecorded: 4, OpenWitnessIOWorker: 1},
			want{ioUring: 1}},
		{"in-window and exec hits are recorded opens", TraceDiagnostics{OpenWitnessAttached: true, OpensRecorded: 4, OpenWitnessInWindow: 9, OpenWitnessExec: 3},
			want{}},
		{"all zero and attached", TraceDiagnostics{OpenWitnessAttached: true}, want{}},
		{"pidfds are no input", TraceDiagnostics{OpenWitnessAttached: true, OpensRecorded: 4, OpenWitnessPidfs: 1504},
			want{}},
		{"a stacked filesystem's layer opens are no input", TraceDiagnostics{OpenWitnessAttached: true, OpensRecorded: 4, OpenWitnessInternal: 319},
			want{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := deriveTraceCoverage(traceCoverageInput{
				Backend:     TraceBackendEBPF,
				Fanotify:    fanotifyOutcome{State: fanotifyActive},
				Diagnostics: tc.d,
			})
			gaps := gapKinds(c)
			n := 0
			for _, g := range c.Gaps {
				if g.Kind == GapOpensUnrecorded {
					n++
				}
			}
			if n > 1 {
				t.Fatalf("%d %s gaps, want one entry: %+v", n, GapOpensUnrecorded, c.Gaps)
			}
			g, ok := gaps[GapOpensUnrecorded]
			if ok != (tc.want.unrecorded > 0) || g.Count != tc.want.unrecorded {
				t.Errorf("%s = %+v (present %v), want count %d", GapOpensUnrecorded, g, ok, tc.want.unrecorded)
			}
			for _, sub := range tc.want.detail {
				if !strings.Contains(g.Detail, sub) {
					t.Errorf("%s detail %q lacks %q", GapOpensUnrecorded, g.Detail, sub)
				}
			}
			if tc.want.unrecorded > 0 && c.Complete {
				t.Errorf("coverage complete with %s", GapOpensUnrecorded)
			}
			if g, ok := gaps[GapIOUringUntraced]; ok != (tc.want.ioUring > 0) || g.Count != tc.want.ioUring {
				t.Errorf("%s = %+v (present %v), want count %d", GapIOUringUntraced, g, ok, tc.want.ioUring)
			}
			g, ok = gaps[GapOpensUnwitnessed]
			if ok != tc.want.unwitnessed {
				t.Errorf("%s present %v, want %v: %+v", GapOpensUnwitnessed, ok, tc.want.unwitnessed, c.Gaps)
			}
			if ok {
				if g.Count != 0 {
					t.Errorf("%s count %d, want 0 (a state, not a count)", GapOpensUnwitnessed, g.Count)
				}
				if dims := gapKindDimensions(GapOpensUnwitnessed); len(dims) != 1 || dims[0] != DimensionFiles {
					t.Errorf("%s dimensions %v, want [%s]", GapOpensUnwitnessed, dims, DimensionFiles)
				}
			}
		})
	}
}

// The witness belongs to the eBPF backend: ptrace records open and creat
// itself, and has no witness, so its absence there is no gap.
func TestDeriveTraceCoverage_OpenWitnessIsEBPFOnly(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendPtrace,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{OpensRecorded: 4, OpenWitnessUnrecorded: 2, OpenWitnessIOWorker: 1},
	})
	gaps := gapKinds(c)
	for _, k := range []string{GapOpensUnwitnessed, GapOpensUnrecorded, GapIOUringUntraced} {
		if _, ok := gaps[k]; ok {
			t.Errorf("ptrace coverage carries %s from witness counters: %+v", k, c.Gaps)
		}
	}
}

// --require-zero-drops fails on the opens the witness saw unrecorded, the
// same count the opens-unrecorded gap carries.
func TestZeroDropsGate_OpenWitnessUnrecorded(t *testing.T) {
	r := &CommandRun{Summary: &TraceSummary{}}
	r.Summary.Diagnostics = TraceDiagnostics{OpenWitnessAttached: true, OpensRecorded: 4, OpenWitnessUnrecorded: 2}
	err := r.zeroDropsGate()
	zd, ok := err.(*ZeroDropsError)
	if !ok || zd.OpensUnrecorded != 2 {
		t.Fatalf("zeroDropsGate = %v, want a ZeroDropsError with OpensUnrecorded 2", err)
	}
}
