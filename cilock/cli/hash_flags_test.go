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

package cli

import (
	"crypto"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// --hashes gitoid:sha256 must stay a gitoid, not collapse to plain sha256 (#24607).
func TestParseHashFlags_KeepsGitOID(t *testing.T) {
	hashes, err := parseHashFlags([]string{"sha256", "gitoid:sha256", "gitoid:sha1", "sha1", "dirHash"})
	if err != nil {
		t.Fatalf("parseHashFlags: %v", err)
	}
	want := []cryptoutil.DigestValue{
		{Hash: crypto.SHA256},
		{Hash: crypto.SHA256, GitOID: true},
		{Hash: crypto.SHA1, GitOID: true},
		{Hash: crypto.SHA1},
		{Hash: crypto.SHA256, DirHash: true},
	}
	if len(hashes) != len(want) {
		t.Fatalf("got %d hashes, want %d: %+v", len(hashes), len(want), hashes)
	}
	for i := range want {
		if hashes[i] != want[i] {
			t.Errorf("hash %d: got %#v, want %#v", i, hashes[i], want[i])
		}
	}

	// What the attestors compute from those values carries a gitoid digest
	// under the gitoid name, and a plain hex digest under sha256.
	ds, err := cryptoutil.CalculateDigestSetFromBytes([]byte("hello"), hashes[:4])
	if err != nil {
		t.Fatalf("CalculateDigestSetFromBytes: %v", err)
	}
	names, err := ds.ToNameMap()
	if err != nil {
		t.Fatalf("ToNameMap: %v", err)
	}
	if !strings.HasPrefix(names["gitoid:sha256"], "gitoid:blob:sha256:") {
		t.Errorf("gitoid:sha256 digest = %q, want a gitoid:blob:sha256: value", names["gitoid:sha256"])
	}
	if !strings.HasPrefix(names["gitoid:sha1"], "gitoid:blob:sha1:") {
		t.Errorf("gitoid:sha1 digest = %q, want a gitoid:blob:sha1: value", names["gitoid:sha1"])
	}
	if names["sha256"] == "" || strings.HasPrefix(names["sha256"], "gitoid:") {
		t.Errorf("sha256 digest = %q, want a plain hex digest", names["sha256"])
	}
}

func TestParseHashFlags_UnknownNameErrors(t *testing.T) {
	for _, name := range []string{"md5", "SHA256", "gitoid:md5", "gitoid:", ""} {
		if _, err := parseHashFlags([]string{"sha256", name}); err == nil {
			t.Errorf("parseHashFlags(%q) succeeded, want error", name)
		}
	}
}
