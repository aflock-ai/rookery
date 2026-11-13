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

package commandrun

import (
	"slices"
	"strings"
	"testing"
)

func esCoverage(d TraceDiagnostics) *TraceCoverage {
	return deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEndpointSecurity, Diagnostics: d})
}

func esGapOrder(c *TraceCoverage) []string {
	out := make([]string, 0, len(c.Gaps))
	for _, g := range c.Gaps {
		out = append(out, g.Kind)
	}
	return out
}

// The measured clean build (cargo, macOS 27.2): nothing dropped, every read
// hashed, and XPC connects only to listed Apple services. Its only gaps are
// the inet channel ES cannot see and those services.
func TestESCoverageCleanBuild(t *testing.T) {
	c := esCoverage(TraceDiagnostics{ES: &ESTraceDiagnostics{
		Observer: "cilock-esobs", Client: "descendants", Messages: 1807, ReadOpens: 430,
		XPCConnects: map[string]uint64{"com.apple.logd": 16, "com.apple.cfprefsd.agent": 2,
			"com.apple.distributed_notifications@Uv3": 1, "com.apple.system.opendirectoryd.membership": 4},
	}})
	if got, want := esGapOrder(c), []string{GapNetworkInetUnobserved, GapXPCServicesUnobserved}; !slices.Equal(got, want) {
		t.Fatalf("gaps = %v, want %v", got, want)
	}
	if c.Gaps[1].Count != 23 || c.Complete {
		t.Errorf("xpc count = %d, complete = %v", c.Gaps[1].Count, c.Complete)
	}
}

// Every way the stream can fall short is its own counted gap.
func TestESCoverageShortfalls(t *testing.T) {
	c := esCoverage(TraceDiagnostics{UnhashedOpensTotal: 3, ES: &ESTraceDiagnostics{
		EventsDropped: 2, ImagesUnhashed: 1, Outlived: 1, UnixSocketConnects: 4,
		XPCConnects: map[string]uint64{"com.apple.logd": 1, "com.example.helper": 2},
	}})
	want := []string{GapEventsDropped, GapOpensUnhashed, GapImagesUnhashed, GapDescendantsOutlived,
		GapUnixPeersUnobserved, GapNetworkInetUnobserved, GapXPCServicesUnobserved, GapXPCServicesUnlisted}
	if got := esGapOrder(c); !slices.Equal(got, want) {
		t.Fatalf("gaps = %v, want %v", got, want)
	}
	last := c.Gaps[len(c.Gaps)-1]
	if last.Count != 2 || !strings.Contains(last.Detail, "com.example.helper") {
		t.Errorf("unlisted gap = %+v", last)
	}
}

func TestESCoverageNoDiagnostics(t *testing.T) {
	if got := esGapOrder(esCoverage(TraceDiagnostics{})); !slices.Contains(got, GapDiagnosticsMissing) {
		t.Fatalf("gaps = %v", got)
	}
}

// A prefix entry matches its prefix only; a near miss is not listed.
func TestESXPCServiceListed(t *testing.T) {
	for name, want := range map[string]bool{
		"com.apple.logd": true, "com.apple.distributed_notifications@Uv3": true,
		"com.apple.logd.evil": false, "com.apple.distributed_notifications": false, "": false,
	} {
		if got := esXPCServiceListed(name); got != want {
			t.Errorf("esXPCServiceListed(%q) = %v, want %v", name, got, want)
		}
	}
}
