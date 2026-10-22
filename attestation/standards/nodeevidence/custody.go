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
)

// B3 is a table on the registration's platform-signed tuple
// (alps2-mac-node-attestation.md section 6). A tuple it does not list fails
// closed, so a new format credits nothing until a row is written for it.
// Each row reads only fields the platform signed; none re-verifies a TPM
// object.
type custodyRow struct {
	format, binding, custody string
	check                    func(*failures, NodeRegistration, Policy)
}

// custodyTable has no APPLE_APP_ATTEST/APP_ATTEST/se-app-attest row on
// purpose. Measured on macOS 27.2 (Cole, 2026-10-22): App Attest cannot
// attest from a LaunchDaemon (isSupported is false even after LSRegisterURL)
// and a Secure Enclave key is bound to the uid that made it, so the daemon
// node that row described cannot exist. See the consequences section of
// docs/design/planned/alps2-mac-node-attestation.md (section 7). Managed
// Device Attestation is a vendor row (vendor.go) that only the TestifySec
// enterprise verifier registers; this package names no Apple MDA format. Until
// a row is written, an Apple tuple fails node-registration-shape.
var custodyTable = []custodyRow{
	{FormatTPM, BindingAttested, CustodyTPMFixed, checkTPMRow},
}

// checkCustody (B3) dispatches on the tuple.
func checkCustody(f *failures, reg NodeRegistration, p Policy) {
	tuple := []any{reg.AttestationFormat, reg.ProofKeyBinding, reg.Custody}
	if reg.ProofKeyBinding == BindingHumanPaired || reg.ProofKeyBinding == BindingDeclared || reg.Custody == CustodySoftware {
		f.add(CheckTPMAttested, "node-key-custody-declared: the node is %s/%s/%s, a key whose custody someone declared and nothing attested", tuple...)
		return
	}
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
	if k := reg.Key.Attributes; reg.Key.Algorithm != "ecdsa-p256" || k == nil || !k.FixedTPM || !k.FixedParent || !k.SensitiveDataOrigin || !k.Sign || k.Restricted {
		f.add(CheckTPMAttested, "the node key is %s %+v, want ecdsa-p256 fixedTPM fixedParent sensitiveDataOrigin sign, not restricted", reg.Key.Algorithm, k)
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
	if reg.EK.Trust == "tenant-ekpub-allowlist" && (reg.EK.ApprovedBy == nil || reg.EK.ApprovedBy.IdentityID == "" || reg.EK.ApprovedBy.ApprovedAt.IsZero()) {
		f.add(CheckTPMAttested, "the allowlisted EK names no approver")
	}
	checkApprovalGitoid(f, p, ApprovalRef{reg.EK.ApprovalGitoid, "ek", reg.EK.SPKISHA256, reg.Node.TenantID})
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
