// jade:ring local

package vsa

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// vsa registers by name only. policyverify owns the VSA predicate type, and the
// type registry keeps one entry per type, so a vsa type registration would make
// FactoryByType depend on which package's init ran last.
func TestVSARegistersByNameOnly(t *testing.T) {
	if _, ok := attestation.FactoryByName(Name); !ok {
		t.Fatalf("%q is not registered by name", Name)
	}
	if _, ok := attestation.FactoryByType(PredicateType); ok {
		t.Fatalf("vsa registers %s; that type belongs to policyverify", PredicateType)
	}
}

// Every field `cilock verify` signs into a VSA (attestation/slsa
// VerificationSummary plus stepResults) survives a decode and re-encode
// through this attestor, so a parent policy reading a VSA by name sees them.
func TestEveryCilockVerifyFieldSurvivesTheRoundTrip(t *testing.T) {
	in := `{"verifier":{"id":"https://aflock.ai/cilock/verify/policy@v1"},"timeVerified":"2026-10-15T00:00:00Z",
		"resourceUri":"pkg:oci/app@sha256:ab","policy":{"uri":"policy:p@v1","digest":{"sha256":"cd"}},
		"inputAttestations":[{"uri":"att:1","digest":{"sha256":"ef"}}],"verificationResult":"PASSED",
		"verifiedLevels":["SLSA_BUILD_LEVEL_UNEVALUATED"],
		"stepResults":[{"step":"build","passed":["r1"],"rejected":[]}]}`
	a := New()
	if err := json.Unmarshal([]byte(in), a); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var want, got map[string]any
	if err := json.Unmarshal([]byte(in), &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	for k, v := range want {
		if !reflect.DeepEqual(got[k], v) {
			t.Errorf("field %q: got %v, want %v", k, got[k], v)
		}
	}
}
