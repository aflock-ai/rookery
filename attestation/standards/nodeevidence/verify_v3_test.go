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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// node-registration/v4: B3 is a table on the platform-signed tuple, and each
// format is held to its own members. Every refusal is written from what the
// attacker controls: a platform-signed registration whose tuple or members do
// not fit together, or a gitoid nobody can check.

const testAppleAppID = "BV6FQB74F8.com.testifysec.cilock-enclave"

// appleShaped is the credited TPM input re-shaped as a well-formed
// APPLE_APP_ATTEST registration: the tuple, its node-se: ID, its
// ceremony-signed approval and App Attest record, and none of the TPM
// members. Its policy accepts the helper's App ID, and its approval hook
// approves exactly this key in this tenant.
func appleShaped(t *testing.T) (Inputs, Policy) {
	t.Helper()
	in, p := valid(t)
	reg := &in.Registration.Predicate
	reg.AK, reg.EK = nil, nil
	reg.Key.TPMName, reg.Key.Attributes = "", nil
	reg.AttestationFormat, reg.ProofKeyBinding, reg.Custody = FormatAppleAppAttest, BindingAppAttest, CustodySEAppAttest
	reg.Approval = &NodeApproval{Subject: SubjectNodeKey, IdentityID: "3c2b1a09-8f7e-4d6c-a5b4-c3d2e1f0a9b8", AAL: "aal2",
		ApprovedAt: reg.Challenge.ActivatedAt.Add(-time.Hour), ApprovalGitoid: testGitoid}
	act := reg.Challenge.ActivatedAt
	reg.Apple = &AppleAttest{AppID: testAppleAppID, Environment: "production",
		AppAttestKeyID: hex64("e"), AttestationSHA256: hex64("f"), AttestationGitoid: "gitoid:blob:sha256:" + hex64("a"),
		VerifiedAt: act.Add(-2 * time.Hour),
		Assertion:  AppleAssertion{Counter: 1, VerifiedAt: act.Add(-time.Minute)}}
	td, _, _, _ := ParseNodeSPIFFEID(reg.Node.SPIFFEID)
	node, err := NodeSEUUID(reg.Node.TenantID, reg.Key.SPKISHA256)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Node.SPIFFEID, err = NodeSPIFFEID(td, reg.Node.TenantID, node); err != nil {
		t.Fatal(err)
	}
	p.AcceptedAppleAppIDs = []string{testAppleAppID}
	approved := ApprovalRef{testGitoid, ApprovalSubjectNodeKeySPKI, reg.Key.SPKISHA256, reg.Node.TenantID}
	p.VerifyApproval = func(r ApprovalRef) error {
		if r != approved {
			return fmt.Errorf("the ceremony approves %+v, not %+v", approved, r)
		}
		return nil
	}
	return in, p
}

// The Apple row credits a well-formed App-Attested registration, and only that.
// Each refusal is written from what the attacker controls: a statement the
// platform did not sign, an attestation of another App ID, team or
// environment, a key other than the one the receipt is signed by, an approval
// that is absent, unsigned, revoked or for another key, an approval or
// activation out of order with the attestation, an assertion that is absent
// or stale, or members of the other format. A replayed assertion never
// reaches a statement: the platform refuses a counter not above the last one
// it accepted (alps2-mac-node-attestation.md section 10.2), and one statement
// carries no counter history B3 could compare.
func TestVerifyAppleRow(t *testing.T) {
	in, p := appleShaped(t)
	if r := Verify(in, p); !r.Credited {
		t.Fatalf("a well-formed App-Attested registration is not credited: %+v", r.Failed)
	}
	// Nothing bounds the time from attest to approve but revocation: an
	// attestation verified a month before the approval, far past its
	// credential certificate's three days, is still credited.
	in, p = appleShaped(t)
	in.Registration.Predicate.Apple.VerifiedAt = in.Registration.Predicate.Approval.ApprovedAt.Add(-30 * 24 * time.Hour)
	if r := Verify(in, p); !r.Credited {
		t.Fatalf("an approval a month after the attestation is not credited: %+v", r.Failed)
	}
	// A renewal: the same App Attest key, a later counter.
	in, p = appleShaped(t)
	in.Registration.Predicate.Apple.Assertion.Counter = 4096
	if r := Verify(in, p); !r.Credited {
		t.Fatalf("a renewal's later counter is not credited: %+v", r.Failed)
	}
	in, p = appleShaped(t)
	p.AcceptedAppleEnvironments = []string{"development"}
	in.Registration.Predicate.Apple.Environment = "development"
	if r := Verify(in, p); !r.Credited {
		t.Fatalf("a development attestation under a development policy is not credited: %+v", r.Failed)
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherDER, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
	otherSum := sha256.Sum256(otherDER)
	otherDigest := hex.EncodeToString(otherSum[:])

	ap, _ := valid(t)
	for name, tc := range map[string]struct {
		mut    func(*Inputs, *NodeRegistration, *Policy)
		want   Check
		reason string
	}{
		"forged: not signed by the platform anchor": {func(in *Inputs, _ *NodeRegistration, _ *Policy) {
			in.Registration.SignerChainsToAnchor = false
		}, CheckRegistration, "pinned platform anchor"},
		"foreign App ID": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.AppID = "ZZZZZZZZZZ.com.example.keyholder"
		}, CheckTPMAttested, "does not accept"},
		"our bundle under another team": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.AppID = "ZZZZZZZZZZ.com.testifysec.cilock-enclave"
		}, CheckTPMAttested, "does not accept"},
		"our App ID with a suffix": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.AppID = testAppleAppID + ".evil"
		}, CheckTPMAttested, "does not accept"},
		"a verifier that accepts no App ID": {func(_ *Inputs, _ *NodeRegistration, p *Policy) {
			p.AcceptedAppleAppIDs = nil
		}, CheckTPMAttested, "does not accept"},
		"empty App ID under a policy listing it": {func(_ *Inputs, r *NodeRegistration, p *Policy) {
			r.Apple.AppID, p.AcceptedAppleAppIDs = "", []string{""}
		}, CheckTPMAttested, "does not accept"},
		"development attestation under the default policy": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.Environment = "development"
		}, CheckTPMAttested, "environment"},
		"development attestation under a production policy": {func(_ *Inputs, r *NodeRegistration, p *Policy) {
			r.Apple.Environment, p.AcceptedAppleEnvironments = "development", []string{"production"}
		}, CheckTPMAttested, "environment"},
		"empty environment under a policy listing it": {func(_ *Inputs, r *NodeRegistration, p *Policy) {
			r.Apple.Environment, p.AcceptedAppleEnvironments = "", []string{""}
		}, CheckTPMAttested, "environment"},
		"no apple record": {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.Apple = nil }, CheckTPMAttested, `"apple"`},
		"no key id":       {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.Apple.AppAttestKeyID = "" }, CheckTPMAttested, "app_attest_key_id"},
		"no attestation digest": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.AttestationSHA256 = ""
		}, CheckTPMAttested, "attestation_sha256"},
		"no attestation statement": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.AttestationGitoid = ""
		}, CheckTPMAttested, "attestation_gitoid"},
		"attestation statement as bare hex": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.AttestationGitoid = hex64("a")
		}, CheckTPMAttested, "attestation_gitoid"},
		"attestation never verified": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.VerifiedAt = time.Time{}
		}, CheckTPMAttested, "not before the activation"},
		"attestation verified after the activation": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.VerifiedAt = r.Challenge.ActivatedAt.Add(time.Second)
		}, CheckTPMAttested, "not before the activation"},
		"approved before the attestation was verified": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.VerifiedAt = r.Approval.ApprovedAt.Add(time.Second)
		}, CheckTPMAttested, "before the platform verified its attestation"},
		"no assertion": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.Assertion = AppleAssertion{}
		}, CheckTPMAttested, "no fresh assertion"},
		"assertion counter zero": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.Assertion.Counter = 0
		}, CheckTPMAttested, "no fresh assertion"},
		"assertion never verified": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.Assertion.VerifiedAt = time.Time{}
		}, CheckTPMAttested, "no fresh assertion"},
		"assertion verified after the activation": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.Assertion.VerifiedAt = r.Challenge.ActivatedAt.Add(time.Second)
		}, CheckTPMAttested, "no fresh assertion"},
		"an older assertion carried into a later activation": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.Assertion.VerifiedAt = r.Challenge.ActivatedAt.Add(-AppleAssertionFreshness - time.Second)
		}, CheckTPMAttested, "no fresh assertion"},
		"the attestation time standing in for the assertion": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Apple.Assertion.VerifiedAt = r.Apple.VerifiedAt
		}, CheckTPMAttested, "no fresh assertion"},
		"registration names another key than its subject": {func(in *Inputs, r *NodeRegistration, _ *Policy) {
			r.Key.SPKISHA256 = otherDigest
		}, CheckRegistration, "does not hash"},
		"registration for another key than signs the receipt": {func(in *Inputs, r *NodeRegistration, _ *Policy) {
			r.Key.SPKIDERB64, r.Key.SPKISHA256 = base64.StdEncoding.EncodeToString(otherDER), otherDigest
			in.Registration.Subjects[SubjectNodeKey] = otherDigest
		}, CheckReceiptSignature, "does not verify under the registered node key"},
		"node key not P-256": {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.Key.Algorithm = "ed25519" }, CheckTPMAttested, "ecdsa-p256"},
		"registration revoked": {func(in *Inputs, _ *NodeRegistration, _ *Policy) {
			in.Registration.Revocation = RevocationRevoked
		}, CheckRegistration, "unrevoked"},
		"approval revoked": {func(_ *Inputs, _ *NodeRegistration, p *Policy) {
			p.VerifyApproval = func(ApprovalRef) error { return errors.New("the approval was revoked") }
		}, CheckTPMAttested, "the approval was revoked"},
		"approval for another key": {func(_ *Inputs, r *NodeRegistration, p *Policy) {
			approved := ApprovalRef{testGitoid, ApprovalSubjectNodeKeySPKI, otherDigest, r.Node.TenantID}
			p.VerifyApproval = func(got ApprovalRef) error {
				if got != approved {
					return fmt.Errorf("the ceremony approved %s, not %s", approved.SPKISHA256, got.SPKISHA256)
				}
				return nil
			}
		}, CheckTPMAttested, "the ceremony approved"},
		"no approval":                    {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.Approval = nil }, CheckTPMAttested, `"approval"`},
		"approval not ceremony-signed":   {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.Approval.ApprovalGitoid = "" }, CheckTPMAttested, "not ceremony-signed"},
		"approval no verifier can check": {func(_ *Inputs, _ *NodeRegistration, p *Policy) { p.VerifyApproval = nil }, CheckTPMAttested, "cannot check"},
		"approval at aal1":               {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.Approval.AAL = "aal1" }, CheckTPMAttested, "aal2 or aal3"},
		"approval names no approver":     {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.Approval.IdentityID = "" }, CheckTPMAttested, "aal2 or aal3"},
		"approval of the EK, not the node key": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Approval.Subject = "ek"
		}, CheckTPMAttested, "aal2 or aal3"},
		"approved after activation": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Approval.ApprovedAt = r.Challenge.ActivatedAt.Add(time.Second)
		}, CheckTPMAttested, "aal2 or aal3"},
		"an ak on an Apple row":      {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.AK = ap.Registration.Predicate.AK }, CheckTPMAttested, `"ak" or "ek"`},
		"an ek on an Apple row":      {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.EK = ap.Registration.Predicate.EK }, CheckTPMAttested, `"ak" or "ek"`},
		"a tpm_name on an Apple key": {func(_ *Inputs, r *NodeRegistration, _ *Policy) { r.Key.TPMName = ap.Registration.Predicate.Key.TPMName }, CheckTPMAttested, `"tpm_name"`},
		"TPM attributes on an Apple key": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			r.Key.Attributes = ap.Registration.Predicate.Key.Attributes
		}, CheckTPMAttested, `"attributes"`},
		"a node-ek: ID on an Apple row": {func(_ *Inputs, r *NodeRegistration, _ *Policy) {
			td, _, _, _ := ParseNodeSPIFFEID(r.Node.SPIFFEID)
			node, _ := NodeUUID(r.Node.TenantID, r.Key.SPKISHA256)
			r.Node.SPIFFEID, _ = NodeSPIFFEID(td, r.Node.TenantID, node)
		}, CheckRegistration, "node.spiffe_id"},
	} {
		t.Run(name, func(t *testing.T) {
			in, p := appleShaped(t)
			tc.mut(&in, &in.Registration.Predicate, &p)
			requireFailure(t, Verify(in, p), tc.want, tc.reason)
		})
	}
}

// An Apple tuple the table does not list fails closed, however well-formed
// the rest is.
func TestVerifyRefusesAnUnlistedAppleTuple(t *testing.T) {
	for name, tc := range map[string]struct {
		mut    func(*NodeRegistration)
		reason string
	}{
		"ATTESTED on an Apple format":  {func(r *NodeRegistration) { r.ProofKeyBinding = BindingAttested }, "node-registration-shape"},
		"tpm-fixed on an Apple format": {func(r *NodeRegistration) { r.Custody = CustodyTPMFixed }, "node-registration-shape"},
		"APP_ATTEST under TPM":         {func(r *NodeRegistration) { r.AttestationFormat = FormatTPM }, "node-registration-shape"},
		"Managed Device Attestation":   {func(r *NodeRegistration) { r.AttestationFormat = "APPLE_MDA" }, "node-registration-shape"},
		"unknown format":               {func(r *NodeRegistration) { r.AttestationFormat = "ANDROID_KEY_ATTESTATION" }, "node-registration-shape"},
		"empty format":                 {func(r *NodeRegistration) { r.AttestationFormat = "" }, "node-registration-shape"},
		"HUMAN_PAIRED":                 {func(r *NodeRegistration) { r.ProofKeyBinding = BindingHumanPaired }, "node-key-custody-declared"},
		"DECLARED":                     {func(r *NodeRegistration) { r.ProofKeyBinding = BindingDeclared }, "node-key-custody-declared"},
		"software custody":             {func(r *NodeRegistration) { r.Custody = CustodySoftware }, "node-key-custody-declared"},
	} {
		t.Run(name, func(t *testing.T) {
			in, p := appleShaped(t)
			tc.mut(&in.Registration.Predicate)
			requireFailure(t, Verify(in, p), CheckTPMAttested, tc.reason)
		})
	}
}

// The TPM row refuses the Apple members and requires its own.
func TestVerifyRefusesTheWrongMembersOnATPMRow(t *testing.T) {
	ap, _ := appleShaped(t)
	for name, tc := range map[string]struct {
		mut    func(*NodeRegistration)
		want   Check
		reason string
	}{
		"apple block":                {func(r *NodeRegistration) { r.Apple = ap.Registration.Predicate.Apple }, CheckTPMAttested, `"apple"`},
		"top-level approval":         {func(r *NodeRegistration) { r.Approval = ap.Registration.Predicate.Approval }, CheckTPMAttested, `"approval"`},
		"ak absent":                  {func(r *NodeRegistration) { r.AK = nil }, CheckTPMAttested, `"ak"`},
		"ek absent":                  {func(r *NodeRegistration) { r.EK = nil }, CheckTPMAttested, `"ek"`},
		"tpm_name absent":            {func(r *NodeRegistration) { r.Key.TPMName = "" }, CheckTPMAttested, `"tpm_name"`},
		"attributes absent":          {func(r *NodeRegistration) { r.Key.Attributes = nil }, CheckTPMAttested, "node key"},
		"ek absent names no node":    {func(r *NodeRegistration) { r.EK = nil }, CheckRegistration, "node.spiffe_id"},
		"zero attributes on a key":   {func(r *NodeRegistration) { r.Key.Attributes = &KeyAttributes{} }, CheckTPMAttested, "node key"},
		"a node-se: ID on a TPM row": {func(r *NodeRegistration) { r.Node.SPIFFEID = ap.Registration.Predicate.Node.SPIFFEID }, CheckRegistration, "node.spiffe_id"},
	} {
		t.Run(name, func(t *testing.T) {
			in, p := valid(t)
			tc.mut(&in.Registration.Predicate)
			requireFailure(t, Verify(in, p), tc.want, tc.reason)
		})
	}
}

func requireFailure(t *testing.T, r Result, want Check, reason string) {
	t.Helper()
	if r.Credited {
		t.Fatalf("credited; want %s to fail with %q", want, reason)
	}
	for _, f := range r.Failed {
		if f.Check == want && strings.Contains(f.Reason, reason) {
			return
		}
	}
	t.Fatalf("failed %+v; want %s with %q", r.Failed, want, reason)
}

// TestRegistrationSchemaV4: the shape alone holds each format to its members.
func TestRegistrationSchemaV4(t *testing.T) {
	reg := compile(t, RegistrationSchema())
	in, _ := appleShaped(t)
	appleReg := in.Registration.Predicate
	tpm := exampleRegistration()
	del := func(path ...string) func(map[string]any) {
		return func(m map[string]any) {
			for _, k := range path[:len(path)-1] {
				m = m[k].(map[string]any)
			}
			delete(m, path[len(path)-1])
		}
	}
	put := func(key string, v any) func(map[string]any) {
		return func(m map[string]any) { m[key] = asMap(t, v) }
	}
	cases := []struct {
		name string
		base NodeRegistration
		mut  func(map[string]any)
		ok   bool
	}{
		{"apple shape", appleReg, func(map[string]any) {}, true},
		{"tpm example", tpm, func(map[string]any) {}, true},
		{"apple with ak", appleReg, put("ak", tpm.AK), false},
		{"apple with ek", appleReg, put("ek", tpm.EK), false},
		{"apple with tpm_name", appleReg, func(m map[string]any) { m["key"].(map[string]any)["tpm_name"] = tpm.Key.TPMName }, false},
		{"apple with attributes", appleReg, func(m map[string]any) { m["key"].(map[string]any)["attributes"] = asMap(t, tpm.Key.Attributes) }, false},
		{"apple without its apple block", appleReg, del("apple"), false},
		{"apple without its approval", appleReg, del("approval"), false},
		{"tpm without ak", tpm, del("ak"), false},
		{"tpm without ek", tpm, del("ek"), false},
		{"tpm without tpm_name", tpm, del("key", "tpm_name"), false},
		{"tpm without attributes", tpm, del("key", "attributes"), false},
		{"tpm with an apple block", tpm, put("apple", appleReg.Apple), false},
		{"tpm with a top-level approval", tpm, put("approval", appleReg.Approval), false},
		{"apple without its assertion", appleReg, del("apple", "assertion"), false},
		{"apple without its attestation statement", appleReg, del("apple", "attestation_gitoid"), false},
		{"apple assertion counter zero", appleReg, func(m map[string]any) {
			m["apple"].(map[string]any)["assertion"].(map[string]any)["counter"] = 0
		}, false},
		{"apple assertion counter past uint32", appleReg, func(m map[string]any) {
			m["apple"].(map[string]any)["assertion"].(map[string]any)["counter"] = 1 << 32
		}, false},
		{"tpm ek approval_gitoid", tpm, func(m map[string]any) { m["ek"].(map[string]any)["approval_gitoid"] = testGitoid }, true},
		{"tpm ek approval_gitoid bare hex", tpm, func(m map[string]any) { m["ek"].(map[string]any)["approval_gitoid"] = hex64("d") }, false},
		{"tpm ek approval_gitoid sha1", tpm, func(m map[string]any) {
			m["ek"].(map[string]any)["approval_gitoid"] = "gitoid:blob:sha1:" + strings.Repeat("d", 40)
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := asMap(t, c.base)
			c.mut(m)
			if err := reg.Validate(m); (err == nil) != c.ok {
				t.Fatalf("valid=%v, want %v: %v", err == nil, c.ok, err)
			}
		})
	}
}

var testGitoid = "gitoid:blob:sha256:" + hex64("d")

// ek.approval_gitoid is optional until the signing ceremony ships
// (node-approval-ceremony.md section 9.3). When a registration names one, B3
// holds it to the gitoid grammar and to the verifier's hook, and a verifier
// with no hook refuses it: a gitoid nobody checked is no ceremony.
func TestVerifyApprovalGitoid(t *testing.T) {
	ok := func(ApprovalRef) error { return nil }
	for _, tc := range []struct {
		name   string
		gitoid string
		hook   func(ApprovalRef) error
		reason string // "" when credited
	}{
		{"absent passes", "", nil, ""},
		{"checked by the hook", testGitoid, ok, ""},
		{"named, no hook", testGitoid, nil, "cannot check"},
		{"hook refuses", testGitoid, func(ApprovalRef) error { return errors.New("signed by nobody") }, "signed by nobody"},
		{"bare hex", hex64("d"), ok, "approval_gitoid"},
		{"upper-case gitoid", "gitoid:blob:sha256:" + strings.ToUpper(hex64("d")), ok, "approval_gitoid"},
		{"sha1 gitoid", "gitoid:blob:sha1:" + strings.Repeat("d", 40), ok, "approval_gitoid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, p := valid(t)
			reg := in.Registration.Predicate
			reg.EK.ApprovalGitoid = tc.gitoid
			want := ApprovalRef{tc.gitoid, "ek", reg.EK.SPKISHA256, reg.Node.TenantID}
			var seen []ApprovalRef
			if tc.hook != nil {
				p.VerifyApproval = func(r ApprovalRef) error { seen = append(seen, r); return tc.hook(r) }
			}
			r := Verify(in, p)
			if tc.reason != "" {
				requireFailure(t, r, CheckTPMAttested, tc.reason)
				return
			}
			if !r.Credited {
				t.Fatalf("not credited: %+v", r.Failed)
			}
			if tc.gitoid != "" && (len(seen) != 1 || seen[0] != want) {
				t.Fatalf("the hook saw %+v, want exactly %+v", seen, want)
			}
		})
	}
}

// TestVerifyApprovalGitoidAbsentIsRefused is the rule that turns on with the
// ceremony: the PR that makes the platform builder populate approval_gitoid
// (lane dx's node-ek-approval ceremony kind, #14862) deletes this Skip, so the
// producer and the verifier change together and no honest node loses credit.
func TestVerifyApprovalGitoidAbsentIsRefused(t *testing.T) {
	t.Skip("turns on in lane dx's node-ek-approval ceremony PR (#14862, node-approval-ceremony.md section 9.3)")
	in, p := valid(t)
	p.VerifyApproval = func(ApprovalRef) error { return nil }
	requireFailure(t, Verify(in, p), CheckTPMAttested, "approval not ceremony-signed")
}

// An explicit empty environment allowlist accepts no environment, and it
// stays empty through a JSON round trip: with omitempty it decoded as nil,
// which is the production default (Codex on #15013).
func TestAppleEnvironmentDenyAllSurvivesJSON(t *testing.T) {
	raw, err := json.Marshal(Policy{AcceptedAppleEnvironments: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	var back Policy
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.AcceptedAppleEnvironments == nil {
		t.Fatalf("%s decodes the empty environment allowlist as nil, the production default", raw)
	}
	in, p := appleShaped(t)
	p.AcceptedAppleEnvironments = back.AcceptedAppleEnvironments
	if r := Verify(in, p); r.Credited {
		t.Fatal("an empty environment allowlist credited a production attestation")
	}
}
