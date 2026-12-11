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
	"regexp"
	"slices"
	"time"
)

// B3 is a table on the registration's platform-signed tuple
// (alps2-mac-node-attestation.md section 6). A tuple it does not list fails
// closed, so a new format credits nothing until a row is written for it.
// Each row reads only fields the platform signed; none re-verifies a TPM or
// App Attest object.
type custodyRow struct {
	format, binding, custody string
	check                    func(*failures, NodeRegistration, Policy)
}

// custodyTable. The Apple row is the user-session helper (E-M1-A, 2026-10-22):
// App Attest cannot attest from a LaunchDaemon, so the Secure Enclave node key
// is made, App-Attested and held by the signed helper in the owner's session,
// which signs for cilockd (alps2-mac-node-attestation.md section 7.1, option
// 2). Managed Device Attestation is a vendor row (vendor.go) that only the
// TestifySec enterprise verifier registers; this package names no Apple MDA
// format.
var custodyTable = []custodyRow{
	{FormatTPM, BindingAttested, CustodyTPMFixed, checkTPMRow},
	{FormatAppleAppAttest, BindingAppAttest, CustodySEAppAttest, checkAppleRow},
}

// AppleAssertionFreshness is the activation attempt's TTL: the platform
// verified the App Attest assertion inside the attempt the registration
// activated, never before it began (alps2-mac-node-attestation.md section
// 10.1 step 3).
const AppleAssertionFreshness = 10 * time.Minute

// ApprovalSubjectNodeKeySPKI is the subject of the node-key-approval ceremony
// statement an Apple registration's approval_gitoid names: the node key's
// SPKI digest, in the registration's tenant.
const ApprovalSubjectNodeKeySPKI = "node-key-spki"

// checkAppleRow: an App-Attested Secure Enclave node key
// (alps2-mac-node-attestation.md section 10.5). The platform verified the App
// Attest object once, when the node asked for approval, and a fresh assertion
// by that App Attest key at this activation, its counter strictly above the
// last one the platform accepted. This row reads only what the platform
// signed: nothing here re-verifies Apple's chain, whose credential
// certificate lives three days, and nothing bounds how long the approver
// took. What B3 holds is the order of the three facts (attested, then
// approved, then activated) and that the assertion is fresh to the
// activation.
//
// B3 does not check that the counter increased. One statement carries one
// counter and no history, so a verifier cannot tell a fresh assertion from a
// replayed one; the platform enforces the increase in the activating
// transaction and signs the result, and B2 requires that signature. A rule
// here comparing counters across registrations would need state the verifier
// does not have and would refuse honest nodes whose earlier registrations it
// never saw.
//
// The custody boundary is the helper's keychain access group: the key lives
// in a data-protection keychain group only the helper's entitlements open,
// and those entitlements are bound to the App ID Apple attested. So the App
// ID check below is the custody check.
func checkAppleRow(f *failures, reg NodeRegistration, p Policy) {
	if reg.AK != nil || reg.EK != nil {
		f.add(CheckTPMAttested, `an App-Attested registration carries "ak" or "ek", which only a TPM registration names`)
	}
	if reg.Key.TPMName != "" || reg.Key.Attributes != nil {
		f.add(CheckTPMAttested, `an App-Attested node key carries "tpm_name" or "attributes", which only a TPM key names`)
	}
	if reg.Key.Algorithm != "ecdsa-p256" {
		f.add(CheckTPMAttested, "the App-Attested node key is %q, want ecdsa-p256", reg.Key.Algorithm)
	}
	checkAppleAttest(f, reg, p)
	checkNodeKeyApproval(f, reg, p)
}

func checkAppleAttest(f *failures, reg NodeRegistration, p Policy) {
	a := reg.Apple
	if a == nil {
		f.add(CheckTPMAttested, `the App-Attested registration names no "apple" record`)
		return
	}
	if a.AppID == "" || !slices.Contains(p.AcceptedAppleAppIDs, a.AppID) {
		f.add(CheckTPMAttested, "the node is an App-Attested Secure Enclave key for %q, which this verifier does not accept (accepted: %v)", a.AppID, p.AcceptedAppleAppIDs)
	}
	envs := p.AcceptedAppleEnvironments
	if envs == nil {
		envs = []string{"production"}
	}
	if a.Environment == "" || !slices.Contains(envs, a.Environment) {
		f.add(CheckTPMAttested, "the App Attest environment %q is not accepted (accepted: %v)", a.Environment, envs)
	}
	if !isHex64(a.AppAttestKeyID) || !isHex64(a.AttestationSHA256) || !approvalGitoidRe.MatchString(a.AttestationGitoid) {
		f.add(CheckTPMAttested, "the apple record's app_attest_key_id %q, attestation_sha256 %q or attestation_gitoid %q is malformed", a.AppAttestKeyID, a.AttestationSHA256, a.AttestationGitoid)
	}
	checkAppleTimes(f, a, reg.Challenge.ActivatedAt)
}

// checkAppleTimes: the attestation was verified before the activation, and
// the activation's assertion is fresh to it.
func checkAppleTimes(f *failures, a *AppleAttest, act time.Time) {
	if a.VerifiedAt.IsZero() || act.IsZero() || a.VerifiedAt.After(act) {
		f.add(CheckTPMAttested, "the attestation was verified at %s, not before the activation at %s", fmtT(a.VerifiedAt), fmtT(act))
	}
	as := a.Assertion
	if as.Counter < 1 || as.VerifiedAt.IsZero() || act.IsZero() || as.VerifiedAt.After(act) || act.Sub(as.VerifiedAt) > AppleAssertionFreshness {
		f.add(CheckTPMAttested, "no fresh assertion: counter %d verified at %s, want a counter of at least 1 verified within %s before the activation at %s", as.Counter, fmtT(as.VerifiedAt), AppleAssertionFreshness, fmtT(act))
	}
}

// checkNodeKeyApproval: a human approved this key at AAL2 or above after the
// platform verified its attestation and before it activated, and the
// approval is a ceremony. Unlike an EK's, an Apple node's approval_gitoid is
// required from the first registration: node key approvals are written only
// by the ceremony, so there is no older, ceremony-less approval to stay
// compatible with.
func checkNodeKeyApproval(f *failures, reg NodeRegistration, p Policy) {
	ap := reg.Approval
	if ap == nil {
		f.add(CheckTPMAttested, `the App-Attested registration names no "approval"`)
		return
	}
	if ap.Subject != SubjectNodeKey || !validNodeIDPart(ap.IdentityID) || (ap.AAL != assuranceAAL2 && ap.AAL != "aal3") ||
		ap.ApprovedAt.IsZero() || ap.ApprovedAt.After(reg.Challenge.ActivatedAt) {
		f.add(CheckTPMAttested, "the node key approval %+v does not name the node key, an approver, aal2 or aal3, and a time before activation", *ap)
	}
	if a := reg.Apple; a != nil && (a.VerifiedAt.IsZero() || a.VerifiedAt.After(ap.ApprovedAt)) {
		f.add(CheckTPMAttested, "the node key was approved at %s, before the platform verified its attestation at %s", fmtT(ap.ApprovedAt), fmtT(a.VerifiedAt))
	}
	if ap.ApprovalGitoid == "" {
		f.add(CheckTPMAttested, "the node key approval names no approval_gitoid: it is not ceremony-signed")
		return
	}
	checkApprovalGitoid(f, p, ApprovalRef{ap.ApprovalGitoid, ApprovalSubjectNodeKeySPKI, reg.Key.SPKISHA256, reg.Node.TenantID})
}

// checkCustody (B3) dispatches on the tuple.
func checkCustody(f *failures, reg NodeRegistration, p Policy) {
	tuple := []any{reg.AttestationFormat, reg.ProofKeyBinding, reg.Custody}
	if reg.ProofKeyBinding == BindingHumanPaired || reg.ProofKeyBinding == BindingDeclared || reg.Custody == CustodySoftware {
		f.add(CheckTPMAttested, "node-key-custody-declared: the node is %s/%s/%s, a key whose custody someone declared and nothing attested", tuple...)
		return
	}
	checkNodeKeyAlgorithm(f, reg, p.AcceptedNodeKeyAlgorithms)
	if checkVendor(f, reg, p) {
		return
	}
	for _, row := range custodyTable {
		if reg.AttestationFormat == row.format && reg.ProofKeyBinding == row.binding && reg.Custody == row.custody {
			row.check(f, reg, p)
			return
		}
	}
	f.add(CheckTPMAttested, "node-registration-shape %s/%s/%s: no B3 row credits this tuple", tuple...)
}

// checkTPMRow: a fixed, unrestricted TPM signing key certified by a
// restricted AK under an accepted EK trust, and none of the Apple members.
func checkTPMRow(f *failures, reg NodeRegistration, p Policy) {
	checkTPMKey(f, reg)
	if reg.AK == nil {
		f.add(CheckTPMAttested, `the TPM registration names no "ak"`)
	} else if a := reg.AK.Attributes; !a.Restricted || !a.Sign || !a.FixedTPM || !a.FixedParent {
		f.add(CheckTPMAttested, "the AK is %+v, want restricted sign fixedTPM fixedParent", a)
	}
	checkEKTrust(f, reg, p)
}

// checkTPMKey: the TPM row's own key members, and none of the Apple ones.
func checkTPMKey(f *failures, reg NodeRegistration) {
	if reg.Apple != nil {
		f.add(CheckTPMAttested, `a TPM registration carries "apple", which only an App-Attested registration names`)
	}
	if reg.Approval != nil {
		f.add(CheckTPMAttested, `a TPM registration carries a top-level "approval"; a TPM node's approver is ek.approved_by`)
	}
	if reg.Key.TPMName == "" {
		f.add(CheckTPMAttested, `the TPM node key names no "tpm_name"`)
	}
	if k := reg.Key.Attributes; !slices.Contains(NodeKeyAlgorithms, reg.Key.Algorithm) || k == nil || !k.FixedTPM || !k.FixedParent || !k.SensitiveDataOrigin || !k.Sign || k.Restricted {
		f.add(CheckTPMAttested, "the node key is %s %+v, want ecdsa-p384 or ecdsa-p256 fixedTPM fixedParent sensitiveDataOrigin sign, not restricted", reg.Key.Algorithm, k)
	}
}

// checkNodeKeyAlgorithm: a recorded AK algorithm is one the platform mints,
// under any policy; a policy that lists algorithms requires the node key's in
// it and, when the registration has an AK, the AK's too, and an unrecorded AK
// algorithm is never a match. A Mac's Secure Enclave key is always
// ecdsa-p256, so ["ecdsa-p384"] credits no Mac.
func checkNodeKeyAlgorithm(f *failures, reg NodeRegistration, accepted []string) {
	ak := ""
	if reg.AK != nil {
		ak = reg.AK.Algorithm
		if ak != "" && !slices.Contains(NodeKeyAlgorithms, ak) {
			f.add(CheckTPMAttested, "AK algorithm %q is not an AK algorithm the platform mints (%v)", ak, NodeKeyAlgorithms)
			return
		}
	}
	if accepted == nil {
		return
	}
	if !slices.Contains(accepted, reg.Key.Algorithm) {
		f.add(CheckTPMAttested, "node key algorithm %q is not accepted by this verifier (accepted: %v)", reg.Key.Algorithm, accepted)
	}
	switch {
	case reg.AK == nil:
	case ak == "":
		f.add(CheckTPMAttested, "the registration records no AK algorithm, and this verifier requires one of %v", accepted)
	case !slices.Contains(accepted, ak):
		f.add(CheckTPMAttested, "AK algorithm %q is not accepted by this verifier (accepted: %v)", ak, accepted)
	}
}

// checkEKTrust: an accepted EK trust, an allowlisted EK names its approver,
// and a named approval statement verifies.
func checkEKTrust(f *failures, reg NodeRegistration, p Policy) {
	if reg.EK == nil {
		f.add(CheckTPMAttested, `the TPM registration names no "ek"`)
		return
	}
	if !slices.Contains(p.AcceptedEKTrust, reg.EK.Trust) {
		f.add(CheckTPMAttested, "EK trust %q is not accepted by this verifier (accepted: %v)", reg.EK.Trust, p.AcceptedEKTrust)
	}
	approved := reg.EK.Trust == EKTrustTenantAllowlist || reg.EK.Trust == EKTrustAWSEC2Verified
	if approved && (reg.EK.ApprovedBy == nil || reg.EK.ApprovedBy.IdentityID == "" || reg.EK.ApprovedBy.ApprovedAt.IsZero()) {
		f.add(CheckTPMAttested, "the allowlisted EK names no approver")
	}
	// The platform verifies only an AWS instance, so the verified value
	// with any other comparand is a registration no platform mints.
	if reg.EK.Trust == EKTrustAWSEC2Verified && reg.EK.Comparand != "aws-ec2-api" {
		f.add(CheckTPMAttested, "EK trust %q needs comparand aws-ec2-api, not %q", reg.EK.Trust, reg.EK.Comparand)
	}
	checkApprovalGitoid(f, p, ApprovalRef{reg.EK.ApprovalGitoid, "ek", reg.EK.SPKISHA256, reg.Node.TenantID})
	checkEKKeyType(f, reg.EK.KeyType, p.AcceptedEKKeyTypes)
}

// checkEKKeyType: a recorded key type is one of the TCG templates the
// platform admits, under any policy; a policy that lists types requires a
// recorded one in the list, and an unrecorded type is never a match.
func checkEKKeyType(f *failures, keyType string, accepted []string) {
	switch {
	case keyType != "" && !slices.Contains(EKKeyTypes, keyType):
		f.add(CheckTPMAttested, "EK key type %q is not a TCG EK template the platform admits (%v)", keyType, EKKeyTypes)
	case accepted == nil:
	case keyType == "":
		f.add(CheckTPMAttested, "the registration records no EK key type, and this verifier requires one of %v", accepted)
	case !slices.Contains(accepted, keyType):
		f.add(CheckTPMAttested, "EK key type %q is not accepted by this verifier (accepted: %v)", keyType, accepted)
	}
}

var approvalGitoidRe = regexp.MustCompile(`^gitoid:blob:sha256:[0-9a-f]{64}$`)

// checkApprovalGitoid: a named approval statement is verified by the
// policy's hook, and a verifier without one refuses it. An absent gitoid
// passes until the signing ceremony ships (node-approval-ceremony.md section
// 9.3); TestVerifyApprovalGitoidAbsentIsRefused is the rule that turns on then.
func checkApprovalGitoid(f *failures, p Policy, ref ApprovalRef) {
	switch {
	case ref.Gitoid == "":
	case !approvalGitoidRe.MatchString(ref.Gitoid):
		f.add(CheckTPMAttested, "the %s approval_gitoid %q is not gitoid:blob:sha256:<64 lowercase hex>", ref.Subject, ref.Gitoid)
	case p.VerifyApproval == nil:
		f.add(CheckTPMAttested, "the %s approval_gitoid %s names a signed approval this verifier cannot check", ref.Subject, ref.Gitoid)
	default:
		if err := p.VerifyApproval(ref); err != nil {
			f.add(CheckTPMAttested, "the %s approval_gitoid %s does not verify: %v", ref.Subject, ref.Gitoid, err)
		}
	}
}
