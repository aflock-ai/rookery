// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package commandrun

import (
	"reflect"
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
)

func projectedGapKinds(rs readset.ReadSet) []string {
	k := make([]string, 0, len(rs.Gaps))
	for _, g := range rs.Gaps {
		k = append(k, g.Kind)
	}
	return k
}

func projectionFixture() []ProcessInfo {
	return []ProcessInfo{
		{
			Program:     "/usr/bin/cc",
			OpenedFiles: map[string]cryptoutil.DigestSet{"/src/a.c": nil, "/usr/include/stdio.h": nil},
			FileOps: &FileActivity{
				Writes:  []FileWrite{{Path: "/out/a.o"}},
				Renames: []FileRename{{OldPath: "/out/tmp", NewPath: "/out/b.o"}},
				Deletes: []FileDelete{{Path: "/out/old"}},
			},
		},
		{Program: "/usr/bin/ld", OpenedFiles: map[string]cryptoutil.DigestSet{"/out/a.o": nil}},
	}
}

func TestProjectReadSetMapsTraceRecordsToReadSet(t *testing.T) {
	rs := ProjectReadSet(projectionFixture(), &TraceCoverage{Tracer: "ebpf", Complete: true})
	if rs.Recorder != "ebpf" || rs.Trust != readset.TrustSecurity {
		t.Fatalf("recorder/trust = %q/%q", rs.Recorder, rs.Trust)
	}
	if want := []string{"/out/a.o", "/src/a.c", "/usr/include/stdio.h"}; !slices.Equal(rs.Reads, want) {
		t.Errorf("reads = %v, want %v", rs.Reads, want)
	}
	if want := []string{"/out/a.o", "/out/b.o", "/out/old", "/out/tmp"}; !slices.Equal(rs.Writes, want) {
		t.Errorf("writes = %v, want %v", rs.Writes, want)
	}
	if want := []string{"/usr/bin/cc", "/usr/bin/ld"}; !slices.Equal(rs.Execs, want) {
		t.Errorf("execs = %v, want %v", rs.Execs, want)
	}
}

// The tracers record no failed lookups and no listings. An empty list must
// not read as "none happened": the set says not-observed and is incomplete.
func TestProjectReadSetNeverClaimsProbesOrListings(t *testing.T) {
	rs := ProjectReadSet(projectionFixture(), &TraceCoverage{Tracer: "ptrace+seccomp", Complete: true})
	kinds := projectedGapKinds(rs)
	for _, want := range []string{readset.GapProbesUnobserved, readset.GapListingsUnobserved} {
		if !slices.Contains(kinds, want) {
			t.Errorf("missing gap %s in %v", want, kinds)
		}
	}
	if rs.Complete() {
		t.Error("a projection with unobserved probes must not be Complete")
	}
	if len(rs.Probes) != 0 || len(rs.Listings) != 0 {
		t.Errorf("probes/listings must stay empty, got %v %v", rs.Probes, rs.Listings)
	}
}

func TestProjectReadSetTrustFollowsTheTracerName(t *testing.T) {
	cases := []struct {
		name  string
		cov   *TraceCoverage
		trust string
		gap   string
	}{
		{"ebpf", &TraceCoverage{Tracer: "ebpf", Complete: true}, readset.TrustSecurity, ""},
		{"ptrace", &TraceCoverage{Tracer: "ptrace+seccomp", Complete: true}, readset.TrustSecurity, ""},
		{"darwin", &TraceCoverage{Tracer: "sandbox-exec+oslog", Complete: true}, readset.TrustSecurity, ""},
		{"seccomp-notify forged", &TraceCoverage{Tracer: "seccomp-notify", Complete: true}, readset.TrustUnverified, ""},
		{"case variant", &TraceCoverage{Tracer: "EBPF", Complete: true}, readset.TrustUnverified, ""},
		{"padded", &TraceCoverage{Tracer: "ebpf ", Complete: true}, readset.TrustUnverified, ""},
		{"no coverage", nil, readset.TrustUnverified, readset.GapCoverageMissing},
		{"incomplete without gaps", &TraceCoverage{Tracer: "ebpf"}, readset.TrustSecurity, readset.GapCoverageIncomplete},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := ProjectReadSet(nil, c.cov)
			if rs.Trust != c.trust {
				t.Errorf("trust = %q, want %q", rs.Trust, c.trust)
			}
			if c.trust != readset.TrustSecurity && !slices.Contains(projectedGapKinds(rs), readset.GapNotSecurityGrade) {
				t.Error("a non-security projection must carry not-security-grade")
			}
			if c.gap != "" && !slices.Contains(projectedGapKinds(rs), c.gap) {
				t.Errorf("missing gap %s in %v", c.gap, projectedGapKinds(rs))
			}
		})
	}
}

func TestProjectReadSetCarriesTracerGaps(t *testing.T) {
	cov := &TraceCoverage{Tracer: "ebpf", Gaps: []TraceGap{{Kind: "syscall-stops-lost", Count: 3}, {Kind: "products-unproven"}}}
	rs := ProjectReadSet(nil, cov)
	got := map[string]int{}
	for _, g := range rs.Gaps {
		got[g.Kind] = g.Count
	}
	if got["syscall-stops-lost"] != 3 || got["products-unproven"] != 1 {
		t.Errorf("gaps = %v", got)
	}
}

// A process the eBPF tracer admitted on pid numbers alone may be outside the
// build: its opens must not enter the read set, and the exclusion is a gap.
func TestProjectReadSetLeavesOutUnprovenDescent(t *testing.T) {
	ps := append(projectionFixture(), ProcessInfo{
		Program: "/usr/bin/stranger", DescentUnproven: true,
		OpenedFiles: map[string]cryptoutil.DigestSet{"/etc/secret": nil},
	})
	rs := ProjectReadSet(ps, &TraceCoverage{Tracer: "ebpf", Complete: true})
	if slices.Contains(rs.Reads, "/etc/secret") || slices.Contains(rs.Execs, "/usr/bin/stranger") {
		t.Errorf("unproven descent leaked in: %v %v", rs.Reads, rs.Execs)
	}
	if !slices.Contains(projectedGapKinds(rs), readset.GapDescentUnproven) {
		t.Error("exclusion must be a gap")
	}
}

func TestProjectReadSetIsOrderIndependent(t *testing.T) {
	a := projectionFixture()
	b := []ProcessInfo{a[1], a[0]}
	cov := &TraceCoverage{Tracer: "ebpf", Complete: true}
	if !reflect.DeepEqual(ProjectReadSet(a, cov), ProjectReadSet(b, cov)) {
		t.Error("process order changed the read set")
	}
}
