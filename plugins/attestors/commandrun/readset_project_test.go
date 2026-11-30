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

// lookupFixture is a ptrace trace that recorded lookups: a missing header the
// compiler tried first, a present one, and one directory it listed.
func lookupFixture() []ProcessInfo {
	ps := projectionFixture()
	ps[0].Probes = []PathProbe{
		{Path: "/src/gen.h", Syscall: "stat", Result: "ENOENT"},
		{Path: "/usr/include/stdio.h", Syscall: "access", Result: ProbeOK},
		{Path: "/src/gen.h", Syscall: "stat", Result: "ENOENT"}, // a second process may repeat one
	}
	ps[0].Listings = []DirListing{{Path: "/src", Digest: "d1", Entries: 3}}
	ps[1].Probes = []PathProbe{{Path: "/out/libx.so", Syscall: "readlink", Result: "EINVAL"},
		{Path: "/out/sym", Syscall: "readlink", Result: ProbeOK, Target: "t1"}}
	return ps
}

func lookupCoverage(tracer string, lost uint64, kinds ...string) *TraceCoverage {
	return &TraceCoverage{Tracer: tracer, Complete: true, Lookups: deriveLookupCoverage(kinds, lost)}
}

// A trace whose coverage says it records every probe and listing carries them
// in the read set and no longer adds the unobserved gaps, so a security-grade
// tracer's read set can be Complete (#18688 section 4.1).
func TestProjectReadSetCarriesRecordedProbesAndListings(t *testing.T) {
	for _, tracer := range []string{"ebpf", "ptrace+seccomp"} {
		t.Run(tracer, func(t *testing.T) {
			rs := ProjectReadSet(lookupFixture(), lookupCoverage(tracer, 0, LookupKindProbe, LookupKindListing))
			want := []readset.Probe{
				{Path: "/out/libx.so", Syscall: "readlink", Result: "EINVAL"},
				{Path: "/out/sym", Syscall: "readlink", Result: "ok", Target: "t1"},
				{Path: "/src/gen.h", Syscall: "stat", Result: "ENOENT"},
				{Path: "/usr/include/stdio.h", Syscall: "access", Result: "ok"},
			}
			if !reflect.DeepEqual(rs.Probes, want) {
				t.Errorf("probes = %+v, want %+v", rs.Probes, want)
			}
			if !slices.Equal(rs.Listings, []string{"/src"}) ||
				!reflect.DeepEqual(rs.ListingDigests, []readset.ListingDigest{{Path: "/src", Digest: "d1"}}) {
				t.Errorf("listings = %v %+v", rs.Listings, rs.ListingDigests)
			}
			if k := projectedGapKinds(rs); len(k) != 0 {
				t.Errorf("gaps = %v, want none", k)
			}
			if !rs.Complete() {
				t.Error("a security-grade read set that recorded probes and listings must be Complete")
			}
		})
	}
}

// Each kind is credited on its own, and a lost lookup, an older producer (no
// lookups record) or a model this reader does not know credits neither.
func TestProjectReadSetCreditsLookupsOnlyWhenTheTraceSaysSo(t *testing.T) {
	cases := []struct {
		name string
		cov  *TraceCoverage
		gaps []string
	}{
		{"probes only", lookupCoverage("ebpf", 0, LookupKindProbe), []string{readset.GapListingsUnobserved}},
		{"listings only", lookupCoverage("ebpf", 0, LookupKindListing), []string{readset.GapProbesUnobserved}},
		{"one lost", lookupCoverage("ebpf", 1, LookupKindProbe, LookupKindListing), []string{readset.GapListingsUnobserved, readset.GapProbesUnobserved}},
		{"older producer", &TraceCoverage{Tracer: "ebpf", Complete: true}, []string{readset.GapListingsUnobserved, readset.GapProbesUnobserved}},
		{"unknown model", &TraceCoverage{Tracer: "ebpf", Complete: true, Lookups: &LookupCoverage{Model: 2, Observed: []string{"probe", "listing"}, Complete: true}},
			[]string{readset.GapListingsUnobserved, readset.GapProbesUnobserved}},
		{"darwin records none", &TraceCoverage{Tracer: "sandbox-exec+oslog", Complete: true}, []string{readset.GapListingsUnobserved, readset.GapProbesUnobserved}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := ProjectReadSet(lookupFixture(), c.cov)
			if got := projectedGapKinds(rs); !slices.Equal(got, c.gaps) {
				t.Errorf("gaps = %v, want %v", got, c.gaps)
			}
			if rs.Complete() {
				t.Error("must not be Complete")
			}
			// A kind the trace does not credit enters the set empty: a list from
			// a trace that lost a lookup, or of a model this reader cannot
			// interpret, would pass for a whole one.
			if slices.Contains(c.gaps, readset.GapProbesUnobserved) && len(rs.Probes) != 0 {
				t.Errorf("probes of an uncredited trace were projected: %+v", rs.Probes)
			}
			if slices.Contains(c.gaps, readset.GapListingsUnobserved) && (len(rs.Listings) != 0 || len(rs.ListingDigests) != 0) {
				t.Errorf("listings of an uncredited trace were projected: %v %+v", rs.Listings, rs.ListingDigests)
			}
		})
	}
}

// A process whose descent from the build is unproven contributes no lookups,
// as it contributes no reads.
func TestProjectReadSetLeavesOutUnprovenDescentLookups(t *testing.T) {
	ps := append(lookupFixture(), ProcessInfo{
		Program: "/usr/bin/stranger", DescentUnproven: true,
		Probes:   []PathProbe{{Path: "/etc/stranger", Syscall: "stat", Result: ProbeOK}},
		Listings: []DirListing{{Path: "/etc", Digest: "x"}},
	})
	rs := ProjectReadSet(ps, lookupCoverage("ebpf", 0, LookupKindProbe, LookupKindListing))
	for _, p := range rs.Probes {
		if p.Path == "/etc/stranger" {
			t.Errorf("unproven descent leaked a probe: %+v", p)
		}
	}
	if slices.Contains(rs.Listings, "/etc") {
		t.Errorf("unproven descent leaked a listing: %v", rs.Listings)
	}
}

// F_OK and X_OK of one name are two questions: both survive the projection, and
// compaction never merges them (review of the projection, 2026-11-29).
func TestProjectReadSetKeepsEachAccessMode(t *testing.T) {
	ps := []ProcessInfo{{Probes: []PathProbe{
		{Path: "/usr/bin/cc", Syscall: "access", Result: ProbeOK, Mode: 0},
		{Path: "/usr/bin/cc", Syscall: "access", Result: ProbeOK, Mode: 1},
		{Path: "/usr/bin/cc", Syscall: "access", Result: ProbeOK, Mode: 1},
	}}}
	rs := ProjectReadSet(ps, lookupCoverage("ptrace+seccomp", 0, LookupKindProbe, LookupKindListing))
	want := []readset.Probe{
		{Path: "/usr/bin/cc", Syscall: "access", Result: "ok"},
		{Path: "/usr/bin/cc", Syscall: "access", Result: "ok", Mode: 1},
	}
	if !reflect.DeepEqual(rs.Probes, want) {
		t.Errorf("probes = %+v, want %+v", rs.Probes, want)
	}
}

// A probe the runtime's seccomp profile answered is not the filesystem's; the
// read set says the command began under one (review, 2026-11-29).
func TestProjectReadSetKeepsTheInheritedFilterProvenance(t *testing.T) {
	cov := lookupCoverage("ptrace+seccomp", 0, LookupKindProbe, LookupKindListing)
	if ProjectReadSet(lookupFixture(), cov).InheritedSeccomp {
		t.Error("a trace with no inherited filter carries the flag")
	}
	cov.Lookups.InheritedSeccomp = true
	rs := ProjectReadSet(lookupFixture(), cov)
	if !rs.InheritedSeccomp {
		t.Error("the projection dropped the inherited-filter provenance")
	}
	if len(rs.Probes) == 0 {
		t.Error("an inherited filter must not drop the probes: they are still what the process was told")
	}
}
