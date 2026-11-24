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
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// HTTP paths on judge-api. Bodies are JSON and none carries a tenant: the
// tenant always comes from the EK allowlist row (begin), the attempt begin
// created (activate), or the registration found by the signer's node key
// (boundary). Begin, activate and boundary take ?tenant_id= (QueryTenantID),
// and judge-api requires it: the node rows are tenant-scoped and these doors
// take no privacy bypass, so a request naming no tenant is answered like a
// miss. It narrows the lookup and is never authority: it must equal the
// tenant the server found, and a mismatch is answered exactly like a miss
// (404 ErrNotFound), so it cannot probe which tenant owns a key.
// CheckTenantScope is the rule. Package attestclient is the node's side of
// begin and activate. Binary fields are standard base64 with padding.
const (
	PathAttestBegin    = "/api/node/attest/begin"    // POST ?tenant_id=
	PathAttestActivate = "/api/node/attest/activate" // POST ?tenant_id=
	PathRegistration   = "/api/node/registration"    // GET ?tenant_id=&key_sha256=<hex>; answers the DSSE envelope
	PathBoundary       = "/api/node/boundary"        // POST the receipt's DSSE envelope ?tenant_id=
	// PathRegistrationSelf is GET ?tenant_id=&key_sha256=<hex> with a
	// HeaderNodeProof; it answers a RegistrationSelf
	// (docs/design/planned/node-registration-self-read.md).
	PathRegistrationSelf = "/api/node/registration/self"

	QueryTenantID = "tenant_id"
)

// ErrTenantScope is CheckTenantScope's refusal. Handlers answer it with the
// same 404 ErrorResponse{Error: ErrNotFound} bytes as a miss.
var ErrTenantScope = errors.New("not_found")

// CheckTenantScope applies an optional ?tenant_id= to the tenant the server
// found. An absent request (empty) imposes nothing; a found tenant that is
// empty never matches a request, and neither does any other value.
func CheckTenantScope(requested, found string) error {
	if requested == "" {
		return nil
	}
	if found == "" || requested != found {
		return ErrTenantScope
	}
	return nil
}

// AttestBeginRequest. EKPublicDER is the EK's DER SubjectPublicKeyInfo.
// AKPublic and KeyPublic are TPMT_PUBLIC as the TPM marshals it, with no
// TPM2B size prefix. EKCertDER is the EK certificate when the TPM has one.
type AttestBeginRequest struct {
	EKPublicDERB64 string `json:"ek_public_der_b64"`
	EKCertDERB64   string `json:"ek_cert_der_b64,omitempty"`
	AKPublicB64    string `json:"ak_public_b64"`
	KeyPublicB64   string `json:"key_public_b64"`
}

// AttestBeginResponse. CredentialBlob and EncryptedSeed are the two values
// MakeCredential produces (go-tpm credactivation.Generate), unmodified. An
// unknown EK is answered 404 with ErrorResponse{Error: ErrNotFound}, the same
// bytes as any other miss.
type AttestBeginResponse struct {
	AttemptID         string `json:"attempt_id"`
	CredentialBlobB64 string `json:"credential_blob_b64"`
	EncryptedSeedB64  string `json:"encrypted_seed_b64"`
	CertifyNonceB64   string `json:"certify_nonce_b64"`
}

// AttestActivateRequest. CertifyAttest is the TPMS_ATTEST bytes and
// CertifySig the TPMT_SIGNATURE bytes TPM2_Certify returned.
type AttestActivateRequest struct {
	AttemptID        string `json:"attempt_id"`
	SecretB64        string `json:"secret_b64"`
	CertifyAttestB64 string `json:"certify_attest_b64"`
	CertifySigB64    string `json:"certify_sig_b64"`
}

// AttestActivateResponse. RegistrationID is the activated attempt's id, the
// registration a node-key renewal names (#14972).
type AttestActivateResponse struct {
	RegistrationID     string `json:"registration_id"`
	RegistrationGitoid string `json:"registration_gitoid"`
}

type BoundaryResponse struct {
	ReceiptGitoid string `json:"receipt_gitoid"`
}

// The self-read's proof: a compact ES256 JWS by the registered node key, in
// HeaderNodeProof, with header typ NodeProofTyp and NodeSelfClaims as its
// payload. Every claim must equal the request it rides on.
const (
	HeaderNodeProof = "Node-Proof"
	NodeProofTyp    = "cilock-node-self-read+jwt"
)

// NodeSelfClaims is the self-read proof's payload. Htu is the platform's URL
// for PathRegistrationSelf with no query; Jti is base64url of at least 16
// random bytes, spent once.
type NodeSelfClaims struct {
	Htm       string `json:"htm"`
	Htu       string `json:"htu"`
	TenantID  string `json:"tenant_id"`
	KeySHA256 string `json:"key_sha256"`
	Iat       int64  `json:"iat"`
	Jti       string `json:"jti"`
}

// The states a node may learn about its own registration. Anything the
// signer cannot prove is a 401 ErrorResponse{Error: ErrSelfUnknown}, never a
// state.
const (
	SelfLive    = "live"
	SelfRevoked = "revoked"
	SelfExpired = "expired"
	SelfPending = "pending"

	ErrSelfUnknown = "unknown"
)

// RegistrationSelf is the 200 body of PathRegistrationSelf.
type RegistrationSelf struct {
	State              string     `json:"state"`
	TenantID           string     `json:"tenant_id"`
	KeySHA256          string     `json:"key_sha256"`
	RegistrationGitoid string     `json:"registration_gitoid,omitempty"`
	NotAfter           *time.Time `json:"not_after,omitempty"`
	RevokedAt          *time.Time `json:"revoked_at,omitempty"`
	// RevocationEpoch is the tenant's count of ended node approvals and
	// registrations, read in the same snapshot as the row. Only a live
	// answer carries it. A pointer, so 0 is told apart from a platform that
	// does not report it (node-registration-self-read.md section 7, #15161).
	RevocationEpoch *int64 `json:"revocation_epoch,omitempty"`
}

// ErrorResponse is every non-2xx body on the node endpoints.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

const ErrNotFound = "not_found"

// ErrNotRegistered answers a launch-boundary receipt whose node key has no live
// registration in the tenant named: revoked, expired, its EK approval
// revoked, another tenant, or a bad signature, all alike.
const ErrNotRegistered = "not_registered"

// Unix sockets. Each message is one JSON object on one line, discriminated
// by Type. The node socket authenticates its caller with SO_PEERCRED.
const (
	NodeSocketPath = "/run/cilockd/node.sock"
	// StatusSocketPath is mode 0666 and answers only MsgNodeStatus: anyone
	// on the host may ask what the node is running, and nothing in the
	// answer is secret.
	StatusSocketPath = "/run/cilockd/status.sock"
	// ShimSocketPathFormat takes the agent user name. One-shot per launch:
	// the node refuses any message after it has sent MsgGo.
	ShimSocketPathFormat = "/run/cilock-launch/%s/ctl.sock"
)

const (
	MsgLaunchRequest = "launch.request"
	MsgLaunchResult  = "launch.result"
	MsgLaunchEnded   = "launch.ended"
	MsgNodeStatus    = "node.status"
	MsgNodeStatusRes = "node.status.result"
	MsgHello         = "hello"
	MsgGo            = "go"
	MsgRefuse        = "refuse"
)

// LaunchRequest. An empty Workspace means the one the agent's drop-in names;
// a non-empty one must equal it. Wait asks the node to keep the connection
// after the result and send LaunchEnded when the unit's main process exits.
type LaunchRequest struct {
	Type      string   `json:"type"`
	User      string   `json:"user"`
	Argv      []string `json:"argv"`
	Workspace string   `json:"workspace"`
	Wait      bool     `json:"wait,omitempty"`
}

// LaunchResult carries exactly one of a receipt and Refusal. A receipt is
// ReceiptGitoid, ReceiptDSSEB64 (the exact envelope bytes the node signed and
// stored) and NodeKeySPKIDERB64 (the node key's DER SPKI): the caller checks
// the gitoid names the bytes and the signature verifies under the node-key
// subject's key, then writes the bytes to its own file.
type LaunchResult struct {
	Type              string   `json:"type"`
	LaunchID          string   `json:"launch_id"`
	ReceiptGitoid     string   `json:"receipt_gitoid,omitempty"`
	ReceiptDSSEB64    string   `json:"receipt_dsse_b64,omitempty"`
	NodeKeySPKIDERB64 string   `json:"node_key_spki_der_b64,omitempty"`
	Refusal           *Refusal `json:"refusal,omitempty"`
}

// LaunchEnded follows a receipt when the request set Wait. ExitStatus is the
// main process's exit code, or 128 plus the signal that killed it.
// Collections is the gitoid of every collection the node signed for this
// launch, always present: [] when it signed none (and until S3, always []).
type LaunchEnded struct {
	Type        string    `json:"type"`
	LaunchID    string    `json:"launch_id"`
	EndedAt     time.Time `json:"ended_at"`
	ExitStatus  int       `json:"exit_status"`
	Collections []string  `json:"collections"`
}

// NodeStatus answers {"type":"node.status"} on StatusSocketPath: what only
// the running node's memory holds. The URLs are the ones the process
// resolved and uses, not a config default; NodeKeySHA256 is SHA-256 of the
// DER SPKI of the key it signs receipts with. Launches is always present.
// It carries no argv, workspace, key or token.
type NodeStatus struct {
	Type          string         `json:"type"`
	PID           int            `json:"pid"`
	StartedAt     time.Time      `json:"started_at"`
	PlatformURL   string         `json:"platform_url"`
	TSAURL        string         `json:"tsa_url"`
	NodeKeySHA256 string         `json:"node_key_sha256"`
	Launches      []StatusLaunch `json:"launches"`
	// ProcView is what the serving account sees of /proc, read when asked:
	// ProcViewFull, or the first reason a same_uid_outside_unit scan it runs
	// could not answer none-at-launch. Absent from a node that predates it.
	ProcView string `json:"proc_view,omitempty"`
}

// The values of NodeStatus.ProcView (#15247).
const (
	ProcViewFull                = "full"
	ProcViewPrivatePIDNamespace = "private-pid-namespace"
	ProcViewMountinfoUnreadable = "mountinfo-unreadable"
	ProcViewNoProcMount         = "no-proc-mount"
	ProcViewHidepid             = "hidepid"
	ProcViewPID1Unreadable      = "pid1-unreadable"
)

// StatusLaunch is one launch registry entry: a launch whose receipt the
// platform holds and whose unit's invocation has not been seen to end.
type StatusLaunch struct {
	LaunchID      string    `json:"launch_id"`
	User          string    `json:"user"`
	Unit          string    `json:"unit"`
	InvocationID  string    `json:"invocation_id"`
	MainPID       uint32    `json:"main_pid"`
	ReceiptGitoid string    `json:"receipt_gitoid"`
	StartedAt     time.Time `json:"started_at"`
}

// RefuseNodeBusy is the launch.result refusal for a connection past the
// node socket's cap: nothing was judged, and the same request retried later
// can succeed. It is the one launch refusal a client may retry unchanged.
const RefuseNodeBusy = "node-busy"

// Refusal is the one shape every node socket refuses with. It carries no
// retry member: launch clients decode with unknown fields refused, so a new
// member would break every deployed client. Whether to retry is the code's.
type Refusal struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
	// RetryAfterSeconds is set only on node-signer-throttled: how long the
	// platform asked the node to wait before exchanging again.
	RetryAfterSeconds int `json:"retry_after_seconds,omitempty"`
}

// Hello is the shim's one message. The exe digests are SHA-256 of the bytes
// the shim read from a safefs fd before it execs the real path, and
// EnvNamesSHA256 is EnvNamesDigest. It carries no session key: the node
// generates that key and it never enters the box (alps2-node-signer.md).
type Hello struct {
	Type            string `json:"type"`
	AgentExeSHA256  string `json:"agent_exe_sha256"`
	CilockExeSHA256 string `json:"cilock_exe_sha256"`
	EnvNamesSHA256  string `json:"env_names_sha256"`
	// Interpreters is the agent's #! chain, outermost first. It is always
	// sent: a native agent sends [], and MarshalJSON writes [] for nil.
	Interpreters []InterpreterDigest `json:"interpreters"`
}

// InterpreterDigest is one #! interpreter the shim measured: the absolute
// path the kernel resolved and the SHA-256 of the bytes it executed.
type InterpreterDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// MarshalJSON writes a nil Interpreters as [], so the member is never null.
func (h Hello) MarshalJSON() ([]byte, error) {
	type wireHello Hello
	if h.Interpreters == nil {
		h.Interpreters = []InterpreterDigest{}
	}
	return json.Marshal(wireHello(h))
}

// CheckInterpreters refuses a chain the node must not accept from a Hello:
// absent (nil, which is how a missing or null member decodes), a path that
// is not absolute, or a digest that is not lower-case hex SHA-256. An empty,
// non-nil chain is a native agent.
func CheckInterpreters(chain []InterpreterDigest) error {
	if chain == nil {
		return errors.New("interpreters absent")
	}
	for i, d := range chain {
		if !strings.HasPrefix(d.Path, "/") {
			return fmt.Errorf("interpreter %d: path %q is not absolute", i, d.Path)
		}
		if !hexDigest.MatchString(d.SHA256) {
			return fmt.Errorf("interpreter %d: digest %q is not lower-case hex sha256", i, d.SHA256)
		}
	}
	return nil
}

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Verdict is the node's answer to Hello: Type MsgGo, or MsgRefuse with Code.
type Verdict struct {
	Type string `json:"type"`
	Code string `json:"code,omitempty"`
}
