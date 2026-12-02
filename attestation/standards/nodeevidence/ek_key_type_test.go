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

package nodeevidence

import (
	"encoding/json"
	"strings"
	"testing"
)

var eccOnly = []string{EKKeyECCNistP256, EKKeyECCNistP384}

func verifyKeyType(t *testing.T, keyType string, accepted []string) Result {
	t.Helper()
	in, p := valid(t)
	in.Registration.Predicate.EK.KeyType = keyType
	p.AcceptedEKKeyTypes = accepted
	return Verify(in, p)
}

func refusedNaming(r Result, frag string) bool {
	for _, f := range r.Failed {
		if f.Check == CheckTPMAttested && strings.Contains(f.Reason, frag) {
			return true
		}
	}
	return false
}

// #24614: a policy that names no EK key types requires none, so every node
// credited before ek.key_type existed keeps its level (contract A14, A15).
func TestEKKeyTypeNilPolicyRequiresNothing(t *testing.T) {
	for _, kt := range []string{"", EKKeyRSA2048, EKKeyECCNistP256, EKKeyECCNistP384} {
		t.Run("key_type="+kt, func(t *testing.T) {
			if r := verifyKeyType(t, kt, nil); !r.Credited {
				t.Fatalf("not credited: %+v", r.Failed)
			}
		})
	}
}

// A policy that lists ECC types requires ECC: the RSA EK is refused by name,
// and a registration that records no type is refused as unrecorded, never
// read as a match.
func TestEKKeyTypeECCOnlyPolicy(t *testing.T) {
	for _, kt := range eccOnly {
		if r := verifyKeyType(t, kt, eccOnly); !r.Credited {
			t.Fatalf("%s not credited under %v: %+v", kt, eccOnly, r.Failed)
		}
	}
	if r := verifyKeyType(t, EKKeyRSA2048, eccOnly); r.Credited || !refusedNaming(r, `EK key type "rsa-2048" is not accepted`) {
		t.Fatalf("rsa-2048 under an ECC-only policy: %+v", r)
	}
	if r := verifyKeyType(t, "", eccOnly); r.Credited || !refusedNaming(r, "records no EK key type") {
		t.Fatalf("an unrecorded key type under an ECC-only policy: %+v", r)
	}
	if r := verifyKeyType(t, EKKeyECCNistP256, []string{}); r.Credited || !refusedNaming(r, "is not accepted") {
		t.Fatalf("an empty list must accept no key type: %+v", r)
	}
}

// A node-registration/v4 predicate decoded from the wire without ek.key_type,
// or with it "" or null, is never read as ECC: a policy that requires ECC
// refuses it, the way boundaryjudge decodes it (plain json.Unmarshal).
func TestEKKeyTypeAbsentOnTheWireIsNeverECC(t *testing.T) {
	for name, mut := range map[string]func(map[string]any){
		"absent": func(ek map[string]any) { delete(ek, "key_type") },
		"empty":  func(ek map[string]any) { ek["key_type"] = "" },
		"null":   func(ek map[string]any) { ek["key_type"] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			in, p := valid(t)
			in.Registration.Predicate.EK.KeyType = EKKeyECCNistP384
			m := asMap(t, in.Registration.Predicate)
			mut(m["ek"].(map[string]any))
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			var pred NodeRegistration
			if err := json.Unmarshal(raw, &pred); err != nil {
				t.Fatal(err)
			}
			in.Registration.Predicate = pred
			p.AcceptedEKKeyTypes = eccOnly
			if r := Verify(in, p); r.Credited || !refusedNaming(r, "records no EK key type") {
				t.Fatalf("a v4 registration with key_type %s under %v: %+v", name, eccOnly, r)
			}
		})
	}
}

// Every value outside the three TCG templates the platform admits is refused
// under any policy, including one that lists it: other curves, other RSA
// sizes, other key types, and near-miss spellings.
func TestEKKeyTypeOutsideTheTemplatesIsRefused(t *testing.T) {
	bad := []string{
		"ecc-nist-p224", "ecc-nist-p521", "ecc-sm2-p256", "ecc-bn-p256",
		"rsa-1024", "rsa-3072", "rsa-4096", "rsa",
		"ed25519", "x25519", "ecc",
		"ECC-NIST-P256", "ecc-sec-p384", "ecc-nist-p256 ", "rsa2048",
	}
	for _, kt := range bad {
		for _, pol := range [][]string{nil, eccOnly, {kt}} {
			r := verifyKeyType(t, kt, pol)
			if r.Credited || !refusedNaming(r, "not a TCG EK template") {
				t.Fatalf("key_type %q under %v: %+v", kt, pol, r)
			}
		}
	}
}

// A JSON round trip keeps an empty list (accept none) apart from no list
// (require nothing), as AcceptedAppleEnvironments does.
func TestEKKeyTypePolicyRoundTripKeepsEmptyApartFromNil(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{{nil, `"accepted_ek_key_types":null`}, {[]string{}, `"accepted_ek_key_types":[]`}} {
		raw, err := json.Marshal(Policy{AcceptedEKKeyTypes: tc.in})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), tc.want) {
			t.Fatalf("%v marshals to %s, want %s", tc.in, raw, tc.want)
		}
		var back Policy
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		if (back.AcceptedEKKeyTypes == nil) != (tc.in == nil) {
			t.Fatalf("%v round-trips to %#v", tc.in, back.AcceptedEKKeyTypes)
		}
	}
}

// The schema admits exactly the three template names, and the member is
// optional so a registration minted before it still validates.
func TestEKKeyTypeSchema(t *testing.T) {
	reg := compile(t, RegistrationSchema())
	for _, tc := range []struct {
		kt any
		ok bool
	}{{nil, true}, {EKKeyRSA2048, true}, {EKKeyECCNistP256, true}, {EKKeyECCNistP384, true},
		{"ecc-nist-p521", false}, {"rsa-3072", false}, {"ed25519", false}, {"", false}, {384, false}} {
		m := asMap(t, exampleRegistration())
		ek := m["ek"].(map[string]any)
		delete(ek, "key_type")
		if tc.kt != nil {
			ek["key_type"] = tc.kt
		}
		if err := reg.Validate(m); (err == nil) != tc.ok {
			t.Fatalf("key_type %v: err=%v, want ok=%v", tc.kt, err, tc.ok)
		}
	}
}
