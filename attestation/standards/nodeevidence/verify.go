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
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
)

// Check names one of B1 to B9 (alps2-linux-v5.md section 3.2).
type Check string

const (
	CheckReceiptSignature Check = "B1"
	CheckRegistration     Check = "B2"
	CheckTPMAttested      Check = "B3"
	CheckProfile          Check = "B4"
	CheckMounts           Check = "B4m"
	CheckReadback         Check = "B5"
	CheckAgentMeasured    Check = "B6"
	CheckSessionBinding   Check = "B7"
	CheckReceiptTime      Check = "B8"
	CheckCoverage         Check = "B9"
)

// Inputs are what the caller (cilock verify, F2) hands the pure decision.
// The registration and the collection were verified by the caller; the
// receipt is verified here, under the registration's own node key, so the
// predicate the checks read is the one that key signed. A zero value is
// always the failing answer: an empty digest or tenant is "unknown", a zero
// time is "no verified timestamp".
type Inputs struct {
	Collection   CollectionFacts   `json:"collection"`
	Receipt      ReceiptFacts      `json:"receipt"`
	Registration RegistrationFacts `json:"registration"`
	// Privilege is every launch-privilege envelope (v2, or v1 read as a
	// development observer) the caller found for
	// this launch, as stored. B5 on a launchd-seatbelt profile requires
	// exactly one, verified here under the registration's node key.
	Privilege []dsse.Envelope `json:"privilege,omitempty"`
}

// CollectionFacts are about the agent's own signed collection.
type CollectionFacts struct {
	// LeafSPKISHA256 is SPKIDigest of the collection signature's leaf (B7).
	LeafSPKISHA256 string `json:"leaf_spki_sha256"`
	// TenantID is the tenant the collection's leaf names. It must equal the
	// registration's node.tenant_id; an empty tenant on either side never
	// matches (B2).
	TenantID string `json:"tenant_id"`
	// TimestampedAt is the verified TSA time over that same signature.
	TimestampedAt time.Time `json:"timestamped_at"`
	// LeafNotBefore and LeafNotAfter are the session leaf's validity, in UTC.
	// B7 requires LeafNotBefore <= TimestampedAt <= LeafNotAfter, so a session
	// key that leaks after its unit ends cannot bind a new collection to an
	// old receipt (launch.ended_at is null in v5.0). Either one zero fails B7.
	LeafNotBefore time.Time `json:"leaf_not_before"`
	LeafNotAfter  time.Time `json:"leaf_not_after"`
	// LeafSPIFFEID is the leaf's one URI SAN; "" when it has none or several.
	// B7d requires it to be the receipt's session.principal.
	LeafSPIFFEID string `json:"leaf_spiffe_id"`
	// LaunchReceiptSubjects is every gitoid:sha256 value the collection
	// statement names under SubjectLaunchReceipt, all of them, so B7e can
	// require exactly one.
	LaunchReceiptSubjects []string `json:"launch_receipt_subjects"`
}

// ReceiptFacts are one launch-boundary/v4 DSSE envelope as stored, and the
// verified TSA time over its signature. Verify decodes
// registration.key.spki_der_b64, requires SHA-256 of the DER to equal
// key.spki_sha256 and the registration's node-key subject, refuses anything
// but a key on the curve key.algorithm names (P-256 or P-384), verifies the
// envelope under that key over the hash its curve signs with (B1, B2), and only then
// reads the statement's subjects and predicate from the verified payload.
type ReceiptFacts struct {
	Envelope      dsse.Envelope `json:"envelope"`
	TimestampedAt time.Time     `json:"timestamped_at"`
	// Gitoid is the bare hex sha256 gitoid of the receipt envelope's exact
	// stored bytes, computed by the caller from the bytes it read, never by
	// re-marshalling Envelope, whose bytes can differ (B7e).
	Gitoid string `json:"gitoid"`
}

// Revocation states. Only RevocationActive passes: "could not tell" is not
// "not revoked".
const (
	RevocationActive  = "active"
	RevocationRevoked = "revoked"
	RevocationUnknown = "unknown"
)

// RegistrationFacts are about the node-registration/v4 envelope whose
// SubjectNodeKey the receipt names.
type RegistrationFacts struct {
	Predicate NodeRegistration  `json:"predicate"`
	Subjects  map[string]string `json:"subjects"`
	// SignerChainsToAnchor: the statement verified under a leaf that chains
	// to the pinned platform anchor (docs/design/alps1-ceiling.md).
	SignerChainsToAnchor bool      `json:"signer_chains_to_anchor"`
	TimestampedAt        time.Time `json:"timestamped_at"`
	Revocation           string    `json:"revocation"`
	// Unverified is why the registration did not verify under the anchor as
	// the platform signer, one reason per missing or failing input, when
	// that is known (judge#15295). Set only with SignerChainsToAnchor false;
	// B2 reports these instead of blaming the anchor.
	Unverified []string `json:"unverified,omitempty"`
}

// Policy is the verifier's configuration. PublishedTemplates is the compiled
// set (D7) plus any --boundary-digest values; AcceptedEKTrust defaults to every
// trust value (D13; boundaryjudge.Policy). AllowedDropinKeys are the "Section.Key" directives a
// per-instance drop-in may carry. It can only narrow: a key B4 has no value
// rule for (dropinRules) is refused even when listed, because an admitted key
// whose value nobody checks admits any value.
type Policy struct {
	PublishedTemplates []string `json:"published_templates"`
	AcceptedEKTrust    []string `json:"accepted_ek_trust"`
	// AcceptedEKKeyTypes are the ek.key_type values B3 credits. Nil requires
	// none, so a verifier that never set it judges as before the member
	// existed; a list (empty included) requires a recorded type in it, so
	// {ecc-nist-p256, ecc-nist-p384} requires an ECC EK. No omitempty, as
	// for AcceptedAppleEnvironments: [] must not round-trip to nil.
	AcceptedEKKeyTypes []string `json:"accepted_ek_key_types"`
	// AcceptedNodeKeyAlgorithms are the key.algorithm (and, on a TPM
	// registration, ak.algorithm) values B3 credits, from NodeKeyAlgorithms.
	// Nil requires none, as for AcceptedEKKeyTypes; a list (empty included)
	// requires the recorded values in it, and an unrecorded ak.algorithm never
	// matches. ["ecdsa-p384"] requires the post-advisory keys and credits no
	// Mac, whose Secure Enclave key is P-256 only.
	AcceptedNodeKeyAlgorithms []string  `json:"accepted_node_key_algorithms"`
	AllowedDropinKeys         []string  `json:"allowed_dropin_keys"`
	Now                       time.Time `json:"now"`
	// PublishedPlistTemplates and PublishedSeatbeltProfiles are the darwin
	// published sets (B4 for a launch-boundary/v5 receipt). Empty publishes
	// nothing, so a verifier without them credits no Mac.
	PublishedPlistTemplates   []string `json:"published_plist_templates,omitempty"`
	PublishedSeatbeltProfiles []string `json:"published_seatbelt_profiles,omitempty"`
	// AcceptedAppleAppIDs are the App IDs (team id . bundle id) whose
	// App-Attested node key B3 credits; empty credits no Apple node. The App
	// ID is what names the helper's keychain access group, the custody
	// boundary (custody.go). AcceptedAppleEnvironments defaults to production
	// only when nil; an empty list accepts no environment. It has no
	// omitempty, so a JSON round trip keeps that empty list as [] instead of
	// turning a deny-all into the production default.
	AcceptedAppleAppIDs       []string `json:"accepted_apple_app_ids,omitempty"`
	AcceptedAppleEnvironments []string `json:"accepted_apple_environments"`
	// AcceptedObserverSigning are the ES observer signing classes B5 credits
	// in a launch-privilege statement (contract A4a). Empty means
	// developer-id only. No shipped default lists development: a development
	// build runs only on Macs our ES profile lists, so only a policy that
	// names it (the TestifySec dogfood policy) credits one.
	AcceptedObserverSigning []string `json:"accepted_observer_signing,omitempty"`
	// PublishedShimCDHashes and PublishedSandboxExecCDHashes are the launcher
	// images B5's exec-chain row (V5-30) credits before the agent: the cilock
	// shim builds, by cdhash, and Apple's /usr/bin/sandbox-exec on each
	// supported macOS build, by cdhash. Empty publishes nothing, so a verifier
	// without them credits no Mac's exec chain.
	PublishedShimCDHashes        []string `json:"published_shim_cdhashes,omitempty"`
	PublishedSandboxExecCDHashes []string `json:"published_sandbox_exec_cdhashes,omitempty"`
	// VerifyApproval resolves and verifies the signed approval statement a
	// registration names by approval_gitoid. Nil refuses every registration
	// that names one: a gitoid nobody checked is not a ceremony.
	VerifyApproval func(ApprovalRef) error `json:"-"`
}

// ApprovalRef is what B3 hands VerifyApproval: the approval statement's
// gitoid and what it must approve, the subject's SPKI digest in the
// registration's tenant.
type ApprovalRef struct {
	Gitoid     string
	Subject    string // "ek" for a TPM node, ApprovalSubjectNodeKeySPKI for an Apple one
	SPKISHA256 string
	TenantID   string
}

// DefaultAllowedDropinKeys: the drop-in `cilock node enable-agent` writes
// (nodeunit.RenderDropIn): the agent's user and its workspace, as the working
// directory and the one writable path under ProtectSystem=strict.
var DefaultAllowedDropinKeys = []string{"Service.User", "Service.WorkingDirectory", "Service.ReadWritePaths"}

// Failure is one failed check and why, in words a person can act on.
type Failure struct {
	Check  Check  `json:"check"`
	Reason string `json:"reason"`
}

// Result: Credited is true only when Failed is empty. EKTrust is the
// registration's ek.trust, printed beside the level (D13).
type Result struct {
	Credited bool      `json:"credited"`
	Failed   []Failure `json:"failed"`
	EKTrust  string    `json:"ek_trust,omitempty"`
}

// Verify decides boundaryByObserver: B1 to B9, each failure named.
func Verify(in Inputs, p Policy) Result { return verify(in, p) }
