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
	"errors"
	"strings"
	"testing"
	"time"
)

// node-registration/v3: B3 is a table on the platform-signed tuple, and each
// format is held to its own members. Every refusal is written from what the
// attacker controls: a platform-signed registration whose tuple or members do
// not fit together, or a gitoid nobody can check.

// appleShaped is the credited TPM input re-shaped as a well-formed
// APPLE_APP_ATTEST registration: the tuple, its approval and App Attest record,
// and none of the TPM members.
func appleShaped(t *testing.T) (Inputs, Policy) {
	t.Helper()
	in, p := valid(t)
	reg := &in.Registration.Predicate
	reg.AK, reg.EK = nil, nil
	reg.Key.TPMName, reg.Key.Attributes = "", nil
	reg.AttestationFormat, reg.ProofKeyBinding, reg.Custody = FormatAppleAppAttest, BindingAppAttest, CustodySEAppAttest
	reg.Approval = &NodeApproval{Subject: SubjectNodeKey, IdentityID: "3c2b1a09-8f7e-4d6c-a5b4-c3d2e1f0a9b8", AAL: "aal2",
		ApprovedAt: reg.Challenge.ActivatedAt.Add(-time.Hour)}
	reg.Apple = &AppleAttest{AppID: "BV6FQB74F8.com.testifysec.cilock-enclave", Environment: "production",
		AppAttestKeyID: hex64("e"), AttestationSHA256: hex64("f"), VerifiedAt: reg.Challenge.ActivatedAt.Add(-time.Minute)}
	return in, p
}

// No B3 row credits an App-Attested node: App Attest cannot attest from a
// LaunchDaemon (measured on macOS 27.2), so the tuple fails closed like any
// unlisted one, however well-formed the rest is.
func TestVerifyRefusesTheAppleTuple(t *testing.T) {
	for name, tc := range map[string]struct {
		mut    func(*NodeRegistration)
		reason string
	}{
		"well-formed App Attest row":   {func(*NodeRegistration) {}, "node-registration-shape"},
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
	// With no EK there is no node ID to recompute: B2 refuses too.
	in, p := appleShaped(t)
	requireFailure(t, Verify(in, p), CheckRegistration, "node.spiffe_id")
}

// The TPM row refuses the Apple members and requires its own.
func TestVerifyRefusesTheWrongMembersOnATPMRow(t *testing.T) {
	ap, _ := appleShaped(t)
	for name, tc := range map[string]struct {
		mut    func(*NodeRegistration)
		want   Check
		reason string
	}{
		"apple block":              {func(r *NodeRegistration) { r.Apple = ap.Registration.Predicate.Apple }, CheckTPMAttested, `"apple"`},
		"top-level approval":       {func(r *NodeRegistration) { r.Approval = ap.Registration.Predicate.Approval }, CheckTPMAttested, `"approval"`},
		"ak absent":                {func(r *NodeRegistration) { r.AK = nil }, CheckTPMAttested, `"ak"`},
		"ek absent":                {func(r *NodeRegistration) { r.EK = nil }, CheckTPMAttested, `"ek"`},
		"tpm_name absent":          {func(r *NodeRegistration) { r.Key.TPMName = "" }, CheckTPMAttested, `"tpm_name"`},
		"attributes absent":        {func(r *NodeRegistration) { r.Key.Attributes = nil }, CheckTPMAttested, "node key"},
		"ek absent names no node":  {func(r *NodeRegistration) { r.EK = nil }, CheckRegistration, "node.spiffe_id"},
		"zero attributes on a key": {func(r *NodeRegistration) { r.Key.Attributes = &KeyAttributes{} }, CheckTPMAttested, "node key"},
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

// TestRegistrationSchemaV3: the shape alone holds each format to its members.
func TestRegistrationSchemaV3(t *testing.T) {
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
