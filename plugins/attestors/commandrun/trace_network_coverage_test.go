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
	"strings"
	"testing"
)

// coverage.network: which ways to reach the network a trace records every
// occurrence of (docs/design/planned/trace-network-coverage.md). Before it, an empty
// connection list from a tracer that could not see UDP (#14821) or sendmsg
// (#14848) read the same as one from a tracer that could.

// No Linux backend records accept, receive, or a connect through io_uring or
// the compat table today, so none may say its network record is complete.
func TestNoLinuxBackendClaimsCompleteNetworkCoverage(t *testing.T) {
	for _, tc := range []struct {
		backend string
		diag    TraceDiagnostics
		want    []string
	}{
		{TraceBackendEBPF, TraceDiagnostics{EBPFSendHookAttached: true}, []string{NetworkPathSend}},
		{TraceBackendEBPF, TraceDiagnostics{}, []string{}},
		{TraceBackendPtrace, TraceDiagnostics{}, []string{}},
	} {
		c := deriveTraceCoverage(traceCoverageInput{Backend: tc.backend, Diagnostics: tc.diag, Fanotify: fanotifyOutcome{State: fanotifyActive}})
		n := c.Network
		if n == nil {
			t.Fatalf("%s: no coverage.network; a Linux trace must state what it records", tc.backend)
		}
		if n.Complete || n.Credited() || c.Complete {
			t.Errorf("%s %+v: network coverage %+v credited", tc.backend, tc.diag, n)
		}
		if strings.Join(n.Observed, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s %+v: observed %v, want %v", tc.backend, tc.diag, n.Observed, tc.want)
		}
		if _, ok := gapKinds(c)[GapNetworkPathsUnobserved]; !ok {
			t.Errorf("%s: incomplete network coverage without the %s gap: %+v", tc.backend, GapNetworkPathsUnobserved, c.Gaps)
		}
	}
}

// Every event that could have carried a network record and never reached the
// trace is counted in lost, on both backends.
func TestNetworkCoverageCountsLostEvents(t *testing.T) {
	for _, tc := range []struct {
		backend string
		diag    TraceDiagnostics
		want    uint64
	}{
		{TraceBackendEBPF, TraceDiagnostics{EBPFSendHookAttached: true, RingbufOpenatDrops: 3, EventsRejectedByUserspace: 2}, 5},
		{TraceBackendPtrace, TraceDiagnostics{PtraceSyscallStopsLost: 4, EventsRejectedByUserspace: 1}, 5},
	} {
		c := deriveTraceCoverage(traceCoverageInput{Backend: tc.backend, Diagnostics: tc.diag, Fanotify: fanotifyOutcome{State: fanotifyActive}})
		if c.Network.Lost != tc.want {
			t.Errorf("%s: lost = %d, want %d", tc.backend, c.Network.Lost, tc.want)
		}
		if g := gapKinds(c)[GapNetworkPathsUnobserved]; g.Count != tc.want {
			t.Errorf("%s: %s count = %d, want %d", tc.backend, GapNetworkPathsUnobserved, g.Count, tc.want)
		}
	}
}

// The macOS backend proves its network channel differently and states no
// network coverage yet; absent is unknown, never credited.
func TestDarwinHasNoNetworkCoverage(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendDarwinSandbox, Diagnostics: TraceDiagnostics{Darwin: &DarwinTraceDiagnostics{NetworkObserved: true}}})
	if c.Network != nil || c.Network.Credited() {
		t.Fatalf("darwin coverage.network = %+v, want absent and never credited", c.Network)
	}
}

// Credited is what a verifier calls. It must not trust the producer's
// complete bit: every field is checked, so a document whose fields disagree
// is refused.
func TestNetworkCoverageCreditedChecksEveryField(t *testing.T) {
	all := NetworkCoveragePaths()
	ok := NetworkCoverage{Model: NetworkCoverageModel, Observed: all, Complete: true}
	if !ok.Credited() {
		t.Fatalf("%+v is the one shape that must be credited", ok)
	}
	for name, n := range map[string]*NetworkCoverage{
		"absent (older producer)": nil,
		"complete false":          {Model: NetworkCoverageModel, Observed: all},
		"a path missing":          {Model: NetworkCoverageModel, Observed: all[1:], Complete: true},
		"a path repeated":         {Model: NetworkCoverageModel, Observed: []string{all[0], all[0], all[0], all[0]}, Complete: true},
		"events lost":             {Model: NetworkCoverageModel, Observed: all, Lost: 1, Complete: true},
		"unknown model":           {Model: NetworkCoverageModel + 1, Observed: all, Complete: true},
		"model zero":              {Observed: all, Complete: true},
	} {
		if n.Credited() {
			t.Errorf("%s: %+v credited", name, n)
		}
	}
}

// A false and an empty list must reach the signed bytes, so absence of a key
// never stands in for either.
func TestNetworkCoverageSerializesFalseAndEmpty(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendPtrace, Fanotify: fanotifyOutcome{State: fanotifyActive}})
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"network":{"model":1,"observed":[],"lost":0,"complete":false}`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("serialized coverage %s lacks %s", b, want)
		}
	}
}
