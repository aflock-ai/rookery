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

// Package nodeevidence holds the frozen contracts for ALPS 2 on Linux
// (docs/design/planned/alps2-linux-v5.md, Appendix B): the node-registration
// and launch-boundary predicates, the HTTP and socket shapes around them, and
// the verifier's inputs. A change to a predicate's shape bumps its type's
// version in the same diff; Schema() is reflected from these structs.
package nodeevidence

import "time"

// Predicate types. The registration is platform-signed (decision D1); the
// receipt is signed by the node's TPM-resident key.
const (
	// RegistrationPredicateType is v4: the apple member gained
	// attestation_gitoid and the activation's assertion
	// (docs/design/planned/alps2-mac-node-attestation.md section 10.5). v3
	// made ak and ek conditional on the format and let an EK name its signed
	// approval; v2 added node.spiffe_id. An older registration is refused by
	// exact type, never read as v4.
	RegistrationPredicateType = "https://pushgate.dev/attestations/node-registration/v4"
	BoundaryPredicateType     = "https://aflock.ai/attestations/launch-boundary/v4"
)

// Statement subject names. Each subject's digest is {"sha256": SPKIDigest}.
const (
	SubjectNodeKey    = "node-key"
	SubjectSessionKey = "session-key"
)

// The registration's platform-signed tuple: attestation_format,
// proof_key_binding and custody. B3 credits only the rows it lists.
const (
	FormatTPM            = "TPM"
	FormatNone           = "NONE"
	FormatAppleAppAttest = "APPLE_APP_ATTEST"

	BindingAttested    = "ATTESTED"
	BindingHumanPaired = "HUMAN_PAIRED"
	BindingDeclared    = "DECLARED"
	// BindingAppAttest is transitive through the helper's code, so it is
	// not spelled ATTESTED.
	BindingAppAttest = "APP_ATTEST"

	CustodyTPMFixed    = "tpm-fixed"
	CustodySoftware    = "software"
	CustodySEAppAttest = "se-app-attest"
)

// NodeRegistration is node-registration/v4, subject SubjectNodeKey. AK and EK
// are present iff the format is TPM; Approval and Apple iff it is
// APPLE_APP_ATTEST. A member the format does not name is a shape failure, in
// the schema and in B3, never ignored. B3's APPLE_APP_ATTEST row is in
// custody.go (checkAppleRow).
type NodeRegistration struct {
	Node              RegisteredNode  `json:"node"`
	Key               NodeKey         `json:"key"`
	AK                *AttestationKey `json:"ak,omitempty"`
	EK                *Endorsement    `json:"ek,omitempty"`
	Approval          *NodeApproval   `json:"approval,omitempty"`
	Apple             *AppleAttest    `json:"apple,omitempty"`
	AttestationFormat string          `json:"attestation_format" jsonschema:"enum=TPM,enum=NONE,enum=APPLE_APP_ATTEST"`
	ProofKeyBinding   string          `json:"proof_key_binding" jsonschema:"enum=ATTESTED,enum=HUMAN_PAIRED,enum=DECLARED,enum=APP_ATTEST"`
	Custody           string          `json:"custody" jsonschema:"enum=tpm-fixed,enum=software,enum=se-app-attest"`
	Challenge         Challenge       `json:"challenge"`
	Valid             Validity        `json:"valid"`
	MintedAt          time.Time       `json:"minted_at"`
}

// EKTrust is ek.trust, or "" when the registration names no EK.
func (r NodeRegistration) EKTrust() string {
	if r.EK == nil {
		return ""
	}
	return r.EK.Trust
}

// NodeApproval is the human approval of an Apple node's key digest
// (alps2-mac-node-attestation.md section 3.1). A TPM row records its approver
// under ek.approved_by instead.
type NodeApproval struct {
	Subject    string    `json:"subject" jsonschema:"enum=node-key"`
	IdentityID string    `json:"identity_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	AAL        string    `json:"aal" jsonschema:"enum=aal2,enum=aal3"`
	ApprovedAt time.Time `json:"approved_at"`
	// ApprovalGitoid names the signed approval statement, as
	// Endorsement.ApprovalGitoid does for an EK.
	ApprovalGitoid string `json:"approval_gitoid,omitempty" jsonschema:"pattern=^gitoid:blob:sha256:[0-9a-f]{64}$"`
}

// AppleAttest is what the platform verified of the App Attest key: the
// attestation object, once, when the node asked for approval (VerifiedAt,
// AttestationGitoid naming the platform's signed statement of it), and the
// assertion this activation verified under that key (section 10.1). The
// verifier never re-verifies Apple's chain (its credential certificate lives
// three days); it reads only these platform-signed fields.
type AppleAttest struct {
	AppID             string         `json:"app_id" jsonschema:"minLength=1"`
	Environment       string         `json:"environment" jsonschema:"enum=production,enum=development"` // jade:allow: Apple's App Attest environments, not deploy targets
	AppAttestKeyID    string         `json:"app_attest_key_id" jsonschema:"pattern=^[0-9a-f]{64}$"`
	AttestationSHA256 string         `json:"attestation_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	AttestationGitoid string         `json:"attestation_gitoid" jsonschema:"pattern=^gitoid:blob:sha256:[0-9a-f]{64}$"`
	VerifiedAt        time.Time      `json:"verified_at"`
	Assertion         AppleAssertion `json:"assertion"`
}

// AppleAssertion is the App Attest assertion the activation verified: its
// counter, which the platform required to be strictly above the last one it
// accepted for this App Attest key, and when it verified it.
type AppleAssertion struct {
	Counter    uint32    `json:"counter" jsonschema:"minimum=1,maximum=4294967295"`
	VerifiedAt time.Time `json:"verified_at"`
}

// RegisteredNode names the registration (ID, one per attested key and
// 30-day window), its tenant, and the node's SPIFFE ID: NodeSPIFFEID of the
// tenant and NodeUUID(tenant, ek.spki_sha256), or for an App-Attested node
// NodeSEUUID(tenant, key.spki_sha256), stable across re-registration. B2
// recomputes it.
type RegisteredNode struct {
	ID       string `json:"id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	TenantID string `json:"tenant_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	SPIFFEID string `json:"spiffe_id" jsonschema:"pattern=^spiffe://[a-z0-9._-]+/tenant/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/node/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// NodeKey is the signing key the receipts are signed with: an unrestricted
// TPM key, or a Secure Enclave key on a Mac. SPKIDERB64 is the key itself
// (standard base64 of the DER SubjectPublicKeyInfo): the verifier checks
// SHA-256 of those bytes equals SPKISHA256 and the statement's node-key
// subject, requires the curve Algorithm names (NodeKeyAlgorithms), and only
// then verifies a receipt under it, over the hash that curve signs with. TPMName
// and Attributes are present iff the format is TPM.
type NodeKey struct {
	Algorithm  string         `json:"algorithm" jsonschema:"enum=ecdsa-p256,enum=ecdsa-p384"`
	SPKIDERB64 string         `json:"spki_der_b64" jsonschema:"pattern=^[A-Za-z0-9+/]+=*$"`
	SPKISHA256 string         `json:"spki_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	TPMName    string         `json:"tpm_name,omitempty" jsonschema:"pattern=^([0-9a-f]{68}|[0-9a-f]{100}|[0-9a-f]{132})$"`
	Attributes *KeyAttributes `json:"attributes,omitempty"`
}

// AttestationKey is the restricted AK that certified the node key.
// Algorithm (NodeKeyAlgorithms) is derived by the platform from the AK public
// area it verified the certification under. Optional: a registration minted
// before it existed carries none, and a policy that lists algorithms
// (Policy.AcceptedNodeKeyAlgorithms) never matches an unrecorded one.
type AttestationKey struct {
	Name       string        `json:"name" jsonschema:"pattern=^([0-9a-f]{68}|[0-9a-f]{100}|[0-9a-f]{132})$"`
	Attributes KeyAttributes `json:"attributes"`
	Algorithm  string        `json:"algorithm,omitempty" jsonschema:"enum=ecdsa-p256,enum=ecdsa-p384"`
}

// key.algorithm and ak.algorithm values. P-384 is the TPM template where the
// TPM has the curve (2026-12-02 NSA advisory); P-256 is the fallback, and the
// only curve a Mac's Secure Enclave signs with.
const (
	NodeKeyECDSAP256 = "ecdsa-p256"
	NodeKeyECDSAP384 = "ecdsa-p384"
)

// NodeKeyAlgorithms is every key.algorithm and ak.algorithm value.
var NodeKeyAlgorithms = []string{NodeKeyECDSAP256, NodeKeyECDSAP384}

// KeyAttributes are TPMA_OBJECT bits, all five always present on both keys.
type KeyAttributes struct {
	FixedTPM            bool `json:"fixedTPM"`
	FixedParent         bool `json:"fixedParent"`
	SensitiveDataOrigin bool `json:"sensitiveDataOrigin"`
	Sign                bool `json:"sign"`
	Restricted          bool `json:"restricted"`
}

// The ek.trust values. EKTrustTenantAllowlist: a human approved the EKpub for
// the tenant; the comparand is what they declared they compared it to, not a
// claim the platform checked (D13). EKTrustAWSEC2Verified: the same human
// approval, and the platform itself asked AWS EC2 GetInstanceTpmEkPub for the
// declared instance and got this EK back
// (docs/design/planned/nitrotpm-ekpub-verification.md). Neither is a
// manufacturer chain.
const (
	EKTrustManufacturerChain = "manufacturer-chain"
	EKTrustTenantAllowlist   = "tenant-ekpub-allowlist"
	EKTrustAWSEC2Verified    = "aws-ec2-ekpub-verified"
)

// ek.key_type values: the EK's TCG default template (EK Credential Profile
// 2.6, B.3.3 L-1, B.3.4 L-2, B.4.4.3 H-3), the three the platform admits.
// The platform derives it from the EK it wrapped the credential to; the node
// never states it (docs/design/planned/node-ek-key-type-policy.md).
const (
	EKKeyRSA2048     = "rsa-2048"
	EKKeyECCNistP256 = "ecc-nist-p256"
	EKKeyECCNistP384 = "ecc-nist-p384"
)

// EKKeyTypes is every ek.key_type value, in template order.
var EKKeyTypes = []string{EKKeyRSA2048, EKKeyECCNistP256, EKKeyECCNistP384}

// Endorsement says why the EK is trusted. Comparand and ApprovedBy are set
// for both approved values (EKTrustTenantAllowlist, EKTrustAWSEC2Verified).
type Endorsement struct {
	SPKISHA256 string    `json:"spki_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	Trust      string    `json:"trust" jsonschema:"enum=manufacturer-chain,enum=tenant-ekpub-allowlist,enum=aws-ec2-ekpub-verified"`
	Comparand  string    `json:"comparand,omitempty" jsonschema:"enum=aws-ec2-api,enum=manual"`
	ApprovedBy *Approval `json:"approved_by,omitempty"`
	// ApprovalGitoid names the signed node-ek-approval statement
	// (node-approval-ceremony.md section 3). Optional until the ceremony
	// ships; when present B3 verifies it through Policy.VerifyApproval.
	ApprovalGitoid string `json:"approval_gitoid,omitempty" jsonschema:"pattern=^gitoid:blob:sha256:[0-9a-f]{64}$"`
	// KeyType is the EK's TCG template (EKKeyTypes). Optional: a
	// registration minted before it records none, which satisfies only a
	// policy that requires no key type (Policy.AcceptedEKKeyTypes).
	KeyType string `json:"key_type,omitempty" jsonschema:"enum=rsa-2048,enum=ecc-nist-p256,enum=ecc-nist-p384"`
}

type Approval struct {
	IdentityID string    `json:"identity_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	AAL        string    `json:"aal" jsonschema:"enum=aal2,enum=aal3"`
	ApprovedAt time.Time `json:"approved_at"`
}

type Challenge struct {
	NonceSHA256 string    `json:"nonce_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	ActivatedAt time.Time `json:"activated_at"`
}

type Validity struct {
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

// LaunchBoundary is launch-boundary/v4, subjects SubjectSessionKey and
// SubjectNodeKey.
type LaunchBoundary struct {
	Launch   Launch       `json:"launch"`
	Host     Host         `json:"host"`
	Profile  Profile      `json:"profile"`
	Agent    Agent        `json:"agent"`
	Session  Session      `json:"session"`
	Readback []Fact       `json:"readback"`
	Denied   []DeniedPath `json:"denied"`
	Mounts   Mounts       `json:"mounts"`
	Egress   Egress       `json:"egress"`
	Coverage Coverage     `json:"coverage"`
}

type Launch struct {
	ID        string     `json:"id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at" jsonschema:"nullable"`
	// UIDExclusive: at launch no process of the agent uid ran outside the
	// unit's cgroup (B9, D4).
	UIDExclusive bool `json:"uid_exclusive"`
}

type Host struct {
	Kernel  string `json:"kernel" jsonschema:"minLength=1"`
	Systemd string `json:"systemd" jsonschema:"minLength=1"`
	Polkit  string `json:"polkit" jsonschema:"minLength=1"`
}

// Profile is the sandbox the node started. BoundarySHA256 is BoundaryDigest
// of this object; TemplateSHA256 is what the published set (D7) lists.
type Profile struct {
	Kind           string   `json:"kind" jsonschema:"enum=systemd-unit"`
	Unit           string   `json:"unit" jsonschema:"pattern=^cilock-agent@[a-z_][a-z0-9_-]*\\.service$"`
	TemplateSHA256 string   `json:"template_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	Dropins        []Dropin `json:"dropins"`
	BoundarySHA256 string   `json:"boundary_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
}

// Dropin is one drop-in the manager loaded, its bytes' digest, and every
// directive in it as the node parsed it, in file order. The verifier reads
// Directives to refuse a drop-in that does more than name the agent's user
// and workspace (the per-instance drop-in, section 5.2 item 2).
type Dropin struct {
	Path       string      `json:"path" jsonschema:"pattern=^/"`
	SHA256     string      `json:"sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	Directives []Directive `json:"directives"`
}

type Directive struct {
	Section string `json:"section" jsonschema:"minLength=1"`
	Key     string `json:"key" jsonschema:"minLength=1"`
	Value   string `json:"value"`
}

type Agent struct {
	UID            int      `json:"uid" jsonschema:"minimum=1"`
	ArgvSHA256     string   `json:"argv_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	Exe            Measured `json:"exe"`
	CilockExe      Measured `json:"cilock_exe"`
	EnvNamesSHA256 string   `json:"env_names_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	// Interpreters is the #! chain the kernel resolved for Exe, outermost
	// first (for `#!/usr/bin/env node`: env, then node). A native binary
	// has none, and the member is then [] rather than absent (v2).
	Interpreters []Interpreter `json:"interpreters"`
}

// SourceShimMeasured is the one measurement source in v2.
const SourceShimMeasured = "shim-measured"

// Interpreter is one #! interpreter: its absolute path, as the kernel
// resolved it, and the digest of the bytes executed, measured like Exe.
type Interpreter struct {
	Path   string `json:"path" jsonschema:"pattern=^/"`
	SHA256 string `json:"sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	Source string `json:"source" jsonschema:"enum=shim-measured"`
}

// Measured is an executable's digest and who took it. The only source is
// SourceShimMeasured: the shim's digest, before exec, of the bytes it read
// from a safefs fd. It then execs the real path, so the agent keeps its own
// execPath and sibling requires.
type Measured struct {
	SHA256 string `json:"sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	Source string `json:"source" jsonschema:"enum=shim-measured"`
}

// Session is the launch's signing session. KeySHA256 is SHA-256 of the
// session key's DER SPKI. v4 adds KeyCustody, where that key lives, and
// Principal, the agent SPIFFE ID whose Fulcio leaf certifies it
// (alps2-node-signer.md section 5.1). v4's only custody is node-memory: the
// node generated the key and never let it into the box. A v3 receipt, whose
// key the shim wrote into the box, has neither member.
type Session struct {
	KeySHA256  string `json:"key_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	Cgroup     string `json:"cgroup" jsonschema:"pattern=^/"`
	MainPID    int    `json:"main_pid" jsonschema:"minimum=1"`
	KeyCustody string `json:"key_custody" jsonschema:"enum=node-memory"`
	Principal  string `json:"principal" jsonschema:"pattern=^spiffe://[a-z0-9._-]+/tenant/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/agent/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// KeyCustodyNodeMemory is v4's one session.key_custody: an in-memory key the
// node generated, behind its uid, that never entered the box.
const KeyCustodyNodeMemory = "node-memory"

// Fact statuses. Unavailable is never read as "not detected".
const (
	StatusObserved    = "observed"
	StatusConfigured  = "configured"
	StatusUnavailable = "unavailable"
	StatusFailed      = "failed"
)

// Read-back fact names the verifier requires observed (B5).
const (
	FactNoNewPrivs    = "no_new_privs"
	FactCapBnd        = "cap_bnd"
	FactCapEff        = "cap_eff"
	FactCapAmb        = "cap_amb"
	FactUID           = "uid"
	FactNetnsDistinct = "netns_distinct"
	// FactStartSocketMode and FactStartSocketOwnerIsNode are a darwin box's
	// start socket as the node lstat'ed it at launch: "0600", and "true"
	// when its owner uid is the node's own euid (macos-es-observer.md
	// section 13 (b)). B4 darwin requires both, observed, once.
	FactStartSocketMode        = "start_socket_mode"
	FactStartSocketOwnerIsNode = "start_socket_owner_is_node"
	// FactSignerPeerPlacement is how a Mac node places a sign.sock peer in
	// the box. Today it is PlacementDeclared with status configured: the
	// node checks only the peer's euid and the job, so the claim is the
	// node's word. Only PlacementESTree, observed, is proven
	// (SignerPeerPlacementProven); M6, the ES tree at session end (5e), is
	// what can produce it (macos-es-observer.md section 13.2).
	FactSignerPeerPlacement = "signer_peer_placement"
)

// The values of a signer_peer_placement row.
const (
	PlacementDeclared = "declared"
	PlacementESTree   = "es-tree"
)

// factTrue is a boolean read-back fact's value when it holds.
const factTrue = "true"

// Fact is one kernel read-back. Source names the reader and the file, e.g.
// "node:/proc/status" or, under D11, "shim:/proc/self/mountinfo".
type Fact struct {
	Fact   string `json:"fact" jsonschema:"pattern=^[a-z][a-z0-9_]*$"`
	Value  string `json:"value"`
	Status string `json:"status" jsonschema:"enum=observed,enum=configured,enum=unavailable,enum=failed"`
	Source string `json:"source" jsonschema:"pattern=^(node|shim):/"`
}

// RequiredDeniedPaths is profile v1's denied set. The verifier owns it, not
// the receipt: a path the receipt omits still fails, and every one is checked
// against every bind in Mounts (B4m).
var RequiredDeniedPaths = []string{
	"/run/user", "/run/dbus", "/run/systemd/private",
	"/run/docker.sock", "/var/run/docker.sock",
	"/run/containerd/containerd.sock", "/run/podman/podman.sock",
}

// DeniedPathKind is the DeniedPath kind of each RequiredDeniedPaths entry, the
// one table the node and the verifier share. /run/dbus is a directory and the
// kind enum has no directory kind; it holds the system bus socket, so socket.
var DeniedPathKind = map[string]string{
	"/run/user": KindSession, "/run/dbus": KindSocket, "/run/systemd/private": KindSocket,
	"/run/docker.sock": KindSocket, "/var/run/docker.sock": KindSocket,
	"/run/containerd/containerd.sock": KindSocket, "/run/podman/podman.sock": KindSocket,
}

// DeniedPath kinds (the schema's enum is session|key|socket).
const (
	KindSession = "session"
	KindKey     = "key"
	KindSocket  = "socket"
)

// MaxAgentMounts bounds Mounts.Agent and Mounts.HostCover. A table past it
// fails B4m; a producer never truncates one to fit.
const MaxAgentMounts = 1024

// Mounts is the agent's mount table as read back after exec (v3). B4m holds
// only for status observed, PID equal to session.main_pid, and no agent mount
// that exposes a RequiredDeniedPaths real path without a mask over it.
// AgentSHA256 and HostSHA256 are SHA-256 of the raw mountinfo bytes read.
// When status is unavailable or failed nothing was read, so both digests are
// "" (never the digest of zero bytes) and every table is []; PID and Source
// still name what was attempted. Schema() enforces both shapes.
type Mounts struct {
	Status      string       `json:"status" jsonschema:"enum=observed,enum=unavailable,enum=failed"`
	Source      string       `json:"source" jsonschema:"enum=node:/proc/mountinfo,enum=shim:/proc/self/mountinfo"`
	PID         int          `json:"pid" jsonschema:"minimum=1"`
	AgentSHA256 string       `json:"agent_sha256"`
	HostSHA256  string       `json:"host_sha256"`
	Agent       []AgentMount `json:"agent" jsonschema:"maxItems=1024"`
	HostCover   []HostMount  `json:"host_cover" jsonschema:"maxItems=1024"` // the cover set; see HostMount
	DeniedReal  []DeniedReal `json:"denied_real"`
	// fresh is a v6 table's fstypes and host devs (MountsV6.shared). It is
	// not a member: a v4 receipt never carries it, so v4 never proves F1d.
	fresh *freshProof
}

// AgentMount is one /proc/<pid>/mountinfo line of the agent: Dev is the
// "major:minor" of the backing filesystem, Root the path within it. Root is
// either an absolute path or an nsfs root such as "net:[4026532609]"; a
// non-path root never matches a path rule, since it is on no tmpfs cover dev.
type AgentMount struct {
	ID     int    `json:"id" jsonschema:"minimum=1"`
	Parent int    `json:"parent" jsonschema:"minimum=0"`
	Dev    string `json:"dev" jsonschema:"pattern=^[0-9]+:[0-9]+$"`
	Root   string `json:"root" jsonschema:"pattern=^(/.*|[a-z]+:\\[[0-9]+\\])$"`
	Point  string `json:"point" jsonschema:"pattern=^/"`
}

// HostMount is one host mountinfo line in the cover set. HostCover holds
// every host mount on the path from / to each DeniedReal.Real (the cover
// chain the verifier walks), plus every host mount at or below each of those
// paths. It is not "the host mounts an agent mount shares a device with": the
// agent's own TemporaryFileSystem=/run shares no dev with the host /run, and
// B4m must still find the host /run cover.
type HostMount struct {
	ID     int    `json:"id" jsonschema:"minimum=1"`
	Parent int    `json:"parent" jsonschema:"minimum=0"`
	Dev    string `json:"dev" jsonschema:"pattern=^[0-9]+:[0-9]+$"`
	Root   string `json:"root" jsonschema:"pattern=^(/.*|[a-z]+:\\[[0-9]+\\])$"`
	Point  string `json:"point" jsonschema:"pattern=^/"`
	FSType string `json:"fstype" jsonschema:"minLength=1"`
}

// DeniedReal is one RequiredDeniedPaths entry resolved on the host: Real is
// its path with symlinks resolved (/var/run/docker.sock -> /run/docker.sock).
type DeniedReal struct {
	Path   string `json:"path" jsonschema:"pattern=^/"`
	Real   string `json:"real" jsonschema:"pattern=^/"`
	Exists bool   `json:"exists"`
}

// DeniedPath is a path the agent must not reach, and what the read-back saw.
type DeniedPath struct {
	Path   string `json:"path" jsonschema:"pattern=^/"`
	Kind   string `json:"kind" jsonschema:"enum=session,enum=key,enum=socket"`
	Status string `json:"status" jsonschema:"enum=inaccessible,enum=accessible,enum=unavailable"`
	Source string `json:"source" jsonschema:"pattern=^(node|shim):/"`
}

// Egress mode none is profile v1 (D6); proxy-socket is the stretch profile.
type Egress struct {
	Mode string `json:"mode" jsonschema:"enum=none,enum=proxy-socket"`
}

// Coverage says what the receipt does not cover (B9).
type Coverage struct {
	LaterImages        string `json:"later_images" jsonschema:"enum=not-covered"`
	SameUIDOutsideUnit string `json:"same_uid_outside_unit" jsonschema:"enum=none-at-launch,enum=present,enum=unknown"`
	Descendants        string `json:"descendants" jsonschema:"enum=cgroup"`
}
