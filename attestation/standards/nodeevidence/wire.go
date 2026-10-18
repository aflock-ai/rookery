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

// HTTP paths on judge-api. Bodies are JSON. No request carries a tenant: the
// tenant comes from the EK allowlist row (begin) or the registered node key.
// Binary fields are standard base64 with padding.
const (
	PathAttestBegin    = "/api/node/attest/begin"
	PathAttestActivate = "/api/node/attest/activate"
	PathRegistration   = "/api/node/registration" // GET ?key_sha256=<hex>; answers the DSSE envelope
	PathBoundary       = "/api/node/boundary"     // POST the receipt's DSSE envelope
)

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

type AttestActivateResponse struct {
	RegistrationGitoid string `json:"registration_gitoid"`
}

type BoundaryResponse struct {
	ReceiptGitoid string `json:"receipt_gitoid"`
}

// ErrorResponse is every non-2xx body on the node endpoints.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

const ErrNotFound = "not_found"

// Unix sockets. Each message is one JSON object on one line, discriminated
// by Type. The node socket authenticates its caller with SO_PEERCRED.
const (
	NodeSocketPath = "/run/cilock-node/node.sock"
	// ShimSocketPathFormat takes the agent user name. One-shot per launch:
	// the node refuses any message after it has sent MsgGo.
	ShimSocketPathFormat = "/run/cilock-launch/%s/ctl.sock"
	// SessionKeyFileEnv names the PKCS#8 PEM ("PRIVATE KEY") P-256 session
	// key the shim wrote (mode 0600) and `cilock run` signs with (G1).
	SessionKeyFileEnv = "CILOCK_SESSION_KEY_FILE"
)

const (
	MsgLaunchRequest = "launch.request"
	MsgLaunchResult  = "launch.result"
	MsgHello         = "hello"
	MsgGo            = "go"
	MsgRefuse        = "refuse"
)

type LaunchRequest struct {
	Type      string   `json:"type"`
	User      string   `json:"user"`
	Argv      []string `json:"argv"`
	Workspace string   `json:"workspace"`
}

// LaunchResult carries exactly one of ReceiptGitoid and Refusal.
type LaunchResult struct {
	Type          string   `json:"type"`
	LaunchID      string   `json:"launch_id"`
	ReceiptGitoid string   `json:"receipt_gitoid,omitempty"`
	Refusal       *Refusal `json:"refusal,omitempty"`
}

type Refusal struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// Hello is the shim's one message. SessionPubDER is the session key's DER
// SubjectPublicKeyInfo; the exe digests are SHA-256 of the bytes the shim
// fexecve(2)s, and EnvNamesSHA256 is EnvNamesDigest.
type Hello struct {
	Type             string `json:"type"`
	AgentExeSHA256   string `json:"agent_exe_sha256"`
	CilockExeSHA256  string `json:"cilock_exe_sha256"`
	EnvNamesSHA256   string `json:"env_names_sha256"`
	SessionPubDERB64 string `json:"session_pub_der_b64"`
}

// Verdict is the node's answer to Hello: Type MsgGo, or MsgRefuse with Code.
type Verdict struct {
	Type string `json:"type"`
	Code string `json:"code,omitempty"`
}
