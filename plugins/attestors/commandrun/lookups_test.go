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

package commandrun

import (
	"encoding/binary"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// dirent64 builds one struct linux_dirent64 record.
func dirent64(name string, typ byte) []byte {
	reclen := (19 + len(name) + 1 + 7) &^ 7
	b := make([]byte, reclen)
	binary.LittleEndian.PutUint64(b[0:], 1)
	binary.LittleEndian.PutUint16(b[16:], uint16(reclen)) //nolint:gosec // small test record
	b[18] = typ
	copy(b[19:], name)
	return b
}

func direntOld(name string, typ byte) []byte {
	reclen := (8 + 8 + 2 + len(name) + 1 + 1 + 7) &^ 7
	b := make([]byte, reclen)
	binary.LittleEndian.PutUint16(b[16:], uint16(reclen)) //nolint:gosec // small test record
	copy(b[18:], name)
	b[reclen-1] = typ
	return b
}

func TestParseDirents64(t *testing.T) {
	buf := slices.Concat(dirent64(".", 4), dirent64("..", 4), dirent64("a.c", 8), dirent64("sub", 4))
	es, ok := parseDirents64(buf)
	if !ok || !reflect.DeepEqual(es, []dirEntry{{".", 4}, {"..", 4}, {"a.c", 8}, {"sub", 4}}) {
		t.Fatalf("entries = %+v ok=%v", es, ok)
	}
	// A buffer that is not whole is never read as a shorter whole one.
	whole := dirent64("abc", 8)
	liar := slices.Clone(whole)
	binary.LittleEndian.PutUint16(liar[16:], uint16(len(liar)+8)) //nolint:gosec // test
	noNul := slices.Clone(whole)
	for i := 19; i < len(noNul); i++ {
		noNul[i] = 'x'
	}
	tinyReclen := slices.Clone(whole)
	binary.LittleEndian.PutUint16(tinyReclen[16:], 8)
	for name, bad := range map[string][]byte{
		"truncated header":       whole[:10],
		"truncated record":       whole[:len(whole)-1],
		"reclen past the buffer": liar,
		"reclen under header":    tinyReclen,
		"name with no NUL":       noNul,
		"trailing partial":       slices.Concat(whole, whole[:5]),
	} {
		if es, ok := parseDirents64(bad); ok {
			t.Errorf("%s: parsed as %+v", name, es)
		}
	}
}

func TestParseDirentsOld(t *testing.T) {
	buf := slices.Concat(direntOld("a.c", 8), direntOld("sub", 4))
	es, ok := parseDirentsOld(buf, 8)
	if !ok || !reflect.DeepEqual(es, []dirEntry{{"a.c", 8}, {"sub", 4}}) {
		t.Fatalf("entries = %+v ok=%v", es, ok)
	}
	if _, ok := parseDirentsOld(buf[:len(buf)-1], 8); ok {
		t.Error("a truncated record parsed")
	}
}

func TestListingDigestFollowsTheOrderTheProcessReceived(t *testing.T) {
	a := []dirEntry{{".", 4}, {"b", 8}, {"a", 8}, {"..", 4}}
	same := []dirEntry{{"b", 8}, {"a", 8}}
	reordered := []dirEntry{{"a", 8}, {"b", 8}}
	da, na := listingDigest(a)
	ds, ns := listingDigest(same)
	dr, _ := listingDigest(reordered)
	if da != ds || na != 2 || ns != 2 {
		t.Errorf("the same names in the same order, with . and .., differ: %s/%d vs %s/%d", da, na, ds, ns)
	}
	// A build that writes a manifest in readdir order writes another one.
	if da == dr {
		t.Error("two orders of the same names share a digest")
	}
	for name, other := range map[string][]dirEntry{
		"a name added":   {{"b", 8}, {"a", 8}, {"c", 8}},
		"a name renamed": {{"b", 8}, {"c", 8}},
		"a type changed": {{"b", 8}, {"a", 4}},
		"a name removed": {{"b", 8}},
	} {
		if d, _ := listingDigest(other); d == da {
			t.Errorf("%s: the digest did not change", name)
		}
	}
	// Names that would collide under a naive join cannot: the NUL and the LF
	// frame each entry.
	x, _ := listingDigest([]dirEntry{{"a\nb", 8}})
	y, _ := listingDigest([]dirEntry{{"a", 8}, {"b", 8}})
	if x == y {
		t.Error("a name with a newline collides with two names")
	}
}

func TestLookupCoverageCredits(t *testing.T) {
	var none *LookupCoverage
	if none.Credits(LookupKindProbe) {
		t.Error("an older producer's absent record credited probes")
	}
	both := deriveLookupCoverage([]string{LookupKindListing, LookupKindProbe}, 0)
	if !both.Complete || !both.Credits(LookupKindProbe) || !both.Credits(LookupKindListing) {
		t.Errorf("a clean full record is not credited: %+v", both)
	}
	if !reflect.DeepEqual(both.Observed, []string{"listing", "probe"}) {
		t.Errorf("observed = %v, want sorted", both.Observed)
	}
	for name, c := range map[string]*LookupCoverage{
		"lost one":      deriveLookupCoverage([]string{"probe", "listing"}, 1),
		"unknown model": {Model: 2, Observed: []string{"probe", "listing"}, Complete: true},
		"zero model":    {Observed: []string{"probe", "listing"}, Complete: true},
		"nothing seen":  deriveLookupCoverage(nil, 0),
	} {
		if c.Credits(LookupKindProbe) || c.Credits(LookupKindListing) {
			t.Errorf("%s: credited %+v", name, c)
		}
	}
	if only := deriveLookupCoverage([]string{LookupKindProbe}, 0); only.Complete || !only.Credits(LookupKindProbe) || only.Credits(LookupKindListing) {
		t.Errorf("a probes-only record: %+v", only)
	}
}

func TestDeriveCoverageCarriesLookupsOnlyWhenTheBackendClaimsThem(t *testing.T) {
	for name, tc := range map[string]struct {
		d    TraceDiagnostics
		want bool
	}{
		"claimed":   {TraceDiagnostics{LookupsObserved: []string{"probe", "listing"}}, true},
		"lost":      {TraceDiagnostics{LookupsObserved: []string{"probe", "listing"}, LookupsLost: 3}, true},
		"unclaimed": {TraceDiagnostics{}, false},
	} {
		c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendPtrace, Diagnostics: tc.d})
		if (c.Lookups != nil) != tc.want {
			t.Errorf("%s: lookups = %+v", name, c.Lookups)
		}
		if tc.d.LookupsLost > 0 && (c.Lookups == nil || c.Lookups.Lost != 3 || c.Lookups.Complete) {
			t.Errorf("%s: lost not carried: %+v", name, c.Lookups)
		}
	}
	// Lookups are not a gap: the verdict every policy already reads is the one
	// it read before the field existed.
	with := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendPtrace, Diagnostics: TraceDiagnostics{LookupsObserved: []string{"probe", "listing"}, LookupsLost: 9}})
	without := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendPtrace})
	if with.Complete != without.Complete || !reflect.DeepEqual(with.Gaps, without.Gaps) {
		t.Errorf("lookups changed coverage.complete or gaps: %+v vs %+v", with, without)
	}
}

// The wire carries both fields, an envelope written before them decodes with
// neither, and a duplicate key is refused as it is for every process field.
func TestProbesAndListingsRoundTripTheWire(t *testing.T) {
	rc := richCommandRun()
	rc.Processes[0].Probes = []PathProbe{{Path: "/src/gen.h", Syscall: "stat", Result: "ENOENT"}, {Path: "/etc/os-release", Syscall: "access", Result: ProbeOK}}
	rc.Processes[0].Listings = []DirListing{{Path: "/src", Digest: strings.Repeat("ab", 32), Entries: 7}}
	b, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"probes":[`) || !strings.Contains(string(b), `"listings":[`) {
		t.Fatalf("the signed body does not carry them: %s", b)
	}
	var back CommandRun
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Processes[0].Probes, rc.Processes[0].Probes) || !reflect.DeepEqual(back.Processes[0].Listings, rc.Processes[0].Listings) {
		t.Errorf("round trip lost them: %+v %+v", back.Processes[0].Probes, back.Processes[0].Listings)
	}
	// An envelope signed before this change has neither key and decodes as it did.
	plain := richCommandRun()
	pb, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(pb), `"probes"`) || strings.Contains(string(pb), `"listings"`) {
		t.Errorf("a trace with no lookups writes the keys: %s", pb)
	}
	dup := strings.Replace(string(b), `"probes":[`, `"probes":[],"probes":[`, 1)
	if err := json.Unmarshal([]byte(dup), &CommandRun{}); err == nil {
		t.Error("a process naming probes twice was decoded: the second would replace the first")
	}
}
