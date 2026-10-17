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

package policyverify

import (
	"crypto"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// #13573: sigstore-go (Kyverno, cosign v3) hex-decodes every digest of every
// statement subject and refuses the whole VSA on the first that is not hex
// (sigstore-go pkg/verify/signature.go:355-362, v1.3.0). The policy subject
// carried the policy's full digest set, gitoid entries included, so no
// platform VSA could be admitted. The subject keeps the plain-hash entries;
// the signed predicate's policy.digest still carries the whole set, so the
// VSA stays bound to the exact policy.
func TestPolicySubjectIsHexOnlyAndMatchesThePredicate(t *testing.T) {
	sha256Hex := strings.Repeat("6c", 32)
	sha1Hex := strings.Repeat("37", 20)
	full := cryptoutil.DigestSet{
		{Hash: crypto.SHA256}:                sha256Hex,
		{Hash: crypto.SHA1, GitOID: true}:    "gitoid:blob:sha1:" + sha1Hex,
		{Hash: crypto.SHA256, GitOID: true}:  "gitoid:blob:sha256:" + strings.Repeat("e3", 32),
		{Hash: crypto.SHA256, DirHash: true}: "h1:" + strings.Repeat("A", 43) + "=",
	}
	a := New()
	a.Policy.URI = uriPolicyV01
	a.Policy.Digest = full

	got, ok := a.Subjects()["policy:"+uriPolicyV01]
	if !ok {
		t.Fatalf("the VSA must still name its policy as a subject; got %v", a.Subjects())
	}
	if len(got) != 1 || got[cryptoutil.DigestValue{Hash: crypto.SHA256}] != sha256Hex {
		t.Fatalf("policy subject = %v, want exactly the sha256 entry of the predicate's policy digest", got)
	}
	if len(a.Policy.Digest) != len(full) {
		t.Fatalf("the predicate's policy.digest must keep every entry, got %v", a.Policy.Digest)
	}
}

// Every subject the attestor emits must decode the way sigstore-go decodes it,
// for every seed shape a platform verify takes for an image (sha256) and for a
// commit (sha1). A gitoid seed is the caller's own subject and stays as given;
// cilock attach refuses such a statement instead (ociattach).
func TestSubjectsForImageAndCommitSeedsAreAllHex(t *testing.T) {
	a := New()
	a.Policy.URI = uriPolicyV01
	a.Policy.Digest = cryptoutil.DigestSet{
		{Hash: crypto.SHA256}:               strings.Repeat("ab", 32),
		{Hash: crypto.SHA1, GitOID: true}:   "gitoid:blob:sha1:" + strings.Repeat("cd", 20),
		{Hash: crypto.SHA256, GitOID: true}: "gitoid:blob:sha256:" + strings.Repeat("ef", 32),
	}
	a.SetSubjectDigests([]cryptoutil.DigestSet{
		{{Hash: crypto.SHA256}: strings.Repeat("12", 32)},
		{{Hash: crypto.SHA1}: strings.Repeat("34", 20)},
	})
	for name, set := range a.Subjects() {
		if len(set) == 0 {
			t.Fatalf("subject %q has no digest", name)
		}
		for dv, v := range set {
			if _, err := hex.DecodeString(v); err != nil {
				t.Fatalf("subject %q digest %+v = %q is not hex: sigstore-go refuses the VSA", name, dv, v)
			}
		}
	}
}

// A policy digest computed with gitoid hashes only has no entry sigstore-go
// can read. The subject is then omitted rather than emitted empty or as
// gitoids; the predicate still names the policy.
func TestPolicySubjectOmittedWhenNoPlainHash(t *testing.T) {
	a := New()
	a.Policy.URI = uriPolicyV01
	a.Policy.Digest = cryptoutil.DigestSet{
		{Hash: crypto.SHA256, GitOID: true}: "gitoid:blob:sha256:" + strings.Repeat("ef", 32),
	}
	if got, ok := a.Subjects()["policy:"+uriPolicyV01]; ok {
		t.Fatalf("policy subject = %v, want it omitted when no plain-hash digest exists", got)
	}
}
