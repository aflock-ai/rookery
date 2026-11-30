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

package readset

import (
	"reflect"
	"testing"
)

func kinds(rs ReadSet) []string {
	k := make([]string, 0, len(rs.Gaps))
	for _, g := range rs.Gaps {
		k = append(k, g.Kind)
	}
	return k
}

// A cache-key set carries the standing gap even when nothing else went wrong,
// and says cache-key, so it can never read as security evidence.
func TestCacheKeySetAlwaysCarriesNotSecurityGrade(t *testing.T) {
	rs := Build(RecorderSeccompNotify, TrustCacheKey, nil, nil)
	if rs.Trust != TrustCacheKey {
		t.Fatalf("trust = %q", rs.Trust)
	}
	if got := kinds(rs); !reflect.DeepEqual(got, []string{GapNotSecurityGrade}) {
		t.Fatalf("gaps = %v, want only %s", got, GapNotSecurityGrade)
	}
	if !rs.Complete() {
		t.Fatal("a clean cache-key run is complete as a read set")
	}
}

// Any other gap, including one this package has never heard of, makes the set
// incomplete: the cache must not serve on a gap it cannot interpret.
func TestAnyOtherGapMakesTheSetIncomplete(t *testing.T) {
	for _, kind := range []string{"io-uring-used", "compat-arch-unobserved", "a-gap-from-the-future"} {
		if Build(RecorderSeccompNotify, TrustCacheKey, nil, map[string]int{kind: 1}).Complete() {
			t.Errorf("gap %q left the set complete", kind)
		}
	}
	if (ReadSet{Gaps: []Gap{{Kind: "x", Count: 0}}}).Complete() {
		t.Error("a listed gap with count 0 still counts")
	}
}

// An observation kind Build does not know becomes a gap rather than vanishing.
func TestUnknownObservationKindIsAGap(t *testing.T) {
	rs := Build(RecorderSeccompNotify, TrustCacheKey, []Observation{{Kind: "ptrace", Path: "/x"}}, nil)
	if rs.Complete() {
		t.Fatalf("an unrecognised observation was dropped silently: %+v", rs)
	}
}

func TestBuildSortsAndSeparatesByKind(t *testing.T) {
	obs := []Observation{
		{Kind: "open", Syscall: "openat", Path: "/w/b.txt"},
		{Kind: "open", Syscall: "openat", Path: "/w/a.txt"},
		{Kind: "open", Syscall: "openat", Path: "/w/a.txt"},
		{Kind: "open", Syscall: "openat", Path: "/w/out.bin", Write: true},
		{Kind: "stat", Syscall: "statx", Path: "/w/missing"},
		{Kind: "access", Syscall: "access", Path: "/w/missing"},
		{Kind: "readlink", Syscall: "readlink", Path: "/w/link"},
		{Kind: "chdir", Syscall: "chdir", Path: "/w/sub"},
		{Kind: "list", Syscall: "getdents64", Path: "/w"},
		{Kind: "exec", Syscall: "execve", Path: "/usr/bin/python3"},
	}
	rs := Build(RecorderSeccompNotify, TrustCacheKey, obs, nil)
	check := func(name string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("reads", rs.Reads, []string{"/w/a.txt", "/w/b.txt"})
	check("writes", rs.Writes, []string{"/w/out.bin"})
	check("listings", rs.Listings, []string{"/w"})
	check("execs", rs.Execs, []string{"/usr/bin/python3"})
	check("probes", rs.Probes, []Probe{
		{Path: "/w/link", Syscall: "readlink"}, {Path: "/w/missing", Syscall: "access"}, {Path: "/w/missing", Syscall: "statx"}, {Path: "/w/sub", Syscall: "chdir"},
	})
	// the same observations in another order give the same set
	rev := make([]Observation, len(obs))
	for i, o := range obs {
		rev[len(obs)-1-i] = o
	}
	if !reflect.DeepEqual(rs, Build(RecorderSeccompNotify, TrustCacheKey, rev, nil)) {
		t.Error("the read set depends on observation order")
	}
}

// Empty lists are empty, not null, so the wire form is stable.
func TestEmptyListsAreNotNil(t *testing.T) {
	rs := Build(RecorderSeccompNotify, TrustCacheKey, nil, nil)
	if rs.Reads == nil || rs.Writes == nil || rs.Probes == nil || rs.Listings == nil || rs.Execs == nil || rs.Gaps == nil {
		t.Fatalf("nil list in %+v", rs)
	}
}
