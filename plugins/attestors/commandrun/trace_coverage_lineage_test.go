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
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// A fanotify event the gate could neither tie to the build's lineage nor
// rule out of it was treated as foreign; the attestation names it. A
// rejection by a lineage that reported forks it could not mark is one of
// them; a rejection by a complete lineage, or by TracerPid, is not.
func TestDeriveTraceCoverage_FanotifyLineageUndecidedIsAGap(t *testing.T) {
	complete := &CaptureDiagnostics{Admission: &ebpf.AdmissionCapture{Mode: "lineage", ForksMarked: 10}}
	failed := &CaptureDiagnostics{Admission: &ebpf.AdmissionCapture{Mode: "lineage", ForksMarked: 10, LineageFail: 1}}
	heuristic := &CaptureDiagnostics{Admission: &ebpf.AdmissionCapture{Mode: "lineage", ForksHeuristic: 1}}
	unread := &CaptureDiagnostics{Admission: &ebpf.AdmissionCapture{Mode: "lineage", CountersUnread: "map gone"}}
	for _, tc := range []struct {
		name    string
		backend string
		d       TraceDiagnostics
		want    uint64
	}{
		{"undecided", TraceBackendPtrace, TraceDiagnostics{FanotifyLineageUndecided: 2}, 2},
		{"disputed", TraceBackendEBPF, TraceDiagnostics{FanotifyLineageDisputed: 1, FanotifyLineageRejected: 1, Capture: complete}, 1},
		{"rejected by a complete lineage", TraceBackendEBPF, TraceDiagnostics{FanotifyLineageRejected: 5, Capture: complete}, 0},
		{"rejected under ptrace", TraceBackendPtrace, TraceDiagnostics{FanotifyLineageRejected: 5}, 0},
		{"rejected by a lineage with failed forks", TraceBackendEBPF, TraceDiagnostics{FanotifyLineageRejected: 5, Capture: failed}, 5},
		{"rejected by a lineage with heuristic forks", TraceBackendEBPF, TraceDiagnostics{FanotifyLineageRejected: 4, Capture: heuristic}, 4},
		{"rejected by a lineage whose counters were unread", TraceBackendEBPF, TraceDiagnostics{FanotifyLineageRejected: 3, Capture: unread}, 3},
		// A disputed event is also a rejected one (senderNotBuild counts it in
		// both): when every rejection is suspect it is counted once (Codex on
		// #16400).
		{"one dispute on a lineage with failed forks", TraceBackendEBPF, TraceDiagnostics{FanotifyLineageDisputed: 1, FanotifyLineageRejected: 1, Capture: failed}, 1},
		{"disputes among suspect rejections", TraceBackendEBPF, TraceDiagnostics{FanotifyLineageUndecided: 1, FanotifyLineageDisputed: 2, FanotifyLineageRejected: 3, Capture: failed}, 4},
		{"disputes on a complete lineage", TraceBackendEBPF, TraceDiagnostics{FanotifyLineageUndecided: 1, FanotifyLineageDisputed: 2, FanotifyLineageRejected: 3, Capture: complete}, 3},
	} {
		c := deriveTraceCoverage(traceCoverageInput{
			Backend:     tc.backend,
			Fanotify:    fanotifyOutcome{State: fanotifyActive},
			Diagnostics: tc.d,
		})
		g, ok := gapKinds(c)[GapFanotifyLineageUndecided]
		if tc.want == 0 {
			if ok {
				t.Errorf("%s: want no %s, got %+v", tc.name, GapFanotifyLineageUndecided, g)
			}
			continue
		}
		if !ok || g.Count != tc.want || c.Complete {
			t.Errorf("%s: want %s %d and incomplete, got %+v (complete=%v)", tc.name, GapFanotifyLineageUndecided, tc.want, g, c.Complete)
		}
	}
}
