// jade:ring local

// Copyright 2026 The Witness Contributors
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

package cryptoutil

import (
	"crypto"
	"testing"
)

// TestDigestStrengthTable pins size and collision strength for every digest
// name the wire format carries (crypto-agility.md §3.1, #24616). The literals
// are spelled out so a change to the table is a visible test change.
func TestDigestStrengthTable(t *testing.T) {
	want := map[string]DigestStrength{
		"sha256":        {Size: 32, CollisionBits: 128},
		"gitoid:sha256": {Size: 32, CollisionBits: 128},
		"dirHash":       {Size: 32, CollisionBits: 128},
		"sha1":          {Size: 20, CollisionBits: 0},
		"gitoid:sha1":   {Size: 20, CollisionBits: 0},
	}
	if len(want) != len(hashesByName) {
		t.Fatalf("the wire vocabulary has %d names, this table %d: add the new name here", len(hashesByName), len(want))
	}
	for name, w := range want {
		dv, err := DigestValueFromString(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, ok := dv.Strength()
		if !ok {
			t.Fatalf("%s: no strength recorded", name)
		}
		if got != w {
			t.Errorf("%s: strength %+v, want %+v", name, got, w)
		}
	}
}

// TestDigestStrengthUnknownIsAbsent: a DigestValue outside the wire vocabulary
// has no strength, never a guessed one. A floor that reads it must refuse.
func TestDigestStrengthUnknownIsAbsent(t *testing.T) {
	for _, dv := range []DigestValue{
		{},
		{Hash: crypto.SHA512},
		{Hash: crypto.MD5},
		{Hash: crypto.SHA512, GitOID: true},
		{Hash: crypto.SHA1, DirHash: true},
		{Hash: crypto.SHA256, GitOID: true, DirHash: true},
	} {
		if s, ok := dv.Strength(); ok {
			t.Errorf("%+v: strength %+v, want none", dv, s)
		}
	}
}

// TestPreferredDigests: what a producer records for a new subject when
// nothing chose a digest. Readers still index subjects by SHA-256, so the
// list must contain it; every entry must be collision resistant and a
// matchable subject algorithm; and a caller cannot change the next caller's
// answer by mutating the slice it got.
func TestPreferredDigests(t *testing.T) {
	got := PreferredDigests()
	if len(got) != 1 || got[0] != (DigestValue{Hash: crypto.SHA256}) {
		t.Fatalf("PreferredDigests() = %+v, want exactly sha256", got)
	}
	for _, dv := range got {
		s, ok := dv.Strength()
		if !ok || s.CollisionBits < 128 {
			t.Errorf("%+v: collision strength %+v (ok=%v), want >= 128 bits", dv, s, ok)
		}
		name, err := HashToString(dv.Hash)
		if err != nil {
			t.Fatalf("%+v: %v", dv, err)
		}
		if _, ok := matchableSubjectAlgorithms[name]; !ok {
			t.Errorf("%s is preferred but not a matchable subject algorithm", name)
		}
	}
	got[0] = DigestValue{Hash: crypto.SHA1}
	if again := PreferredDigests(); again[0] != (DigestValue{Hash: crypto.SHA256}) {
		t.Fatalf("mutating one result changed the next: %+v", again)
	}
}
