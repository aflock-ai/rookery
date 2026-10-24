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

import "crypto/sha256"

// The Apple door (docs/design/planned/alps2-mac-node-attestation.md sections
// 3.1 and 10). Both take ?tenant_id= as the TPM door does, under the same
// CheckTenantScope rule. A node key has a live node key approval in the
// tenant, and the App Attest key that attested it a live row there, before
// begin answers anything but 404.
const (
	PathAttestAppleBegin    = "/api/node/attest/apple/begin"    // POST ?tenant_id=
	PathAttestAppleActivate = "/api/node/attest/apple/activate" // POST ?tenant_id=
)

// AppleBeginRequest. NodeSPKIDER is the Secure Enclave node key's DER
// SubjectPublicKeyInfo; its SHA-256 is the digest a person approved.
type AppleBeginRequest struct {
	NodeSPKIDERB64 string `json:"node_spki_der_b64"`
}

// AppleBeginResponse. Nonce is 32 server bytes, single use, alive as long as
// the attempt (10 minutes).
type AppleBeginResponse struct {
	AttemptID string `json:"attempt_id"`
	NonceB64  string `json:"nonce_b64"`
}

// AppleActivateRequest. Assertion is the CBOR assertion object the helper's
// app-attest-assert op returned for AppleActivateChallenge, by the App Attest
// key AppAttestKeyID names (lowercase hex). Proof is the node key's ASN.1 DER
// ECDSA P-256 signature over SHA-256 of AppleProofMessage. The server
// rebuilds every signed byte from the attempt; nothing signed is taken from
// this body. A successful activation answers AttestActivateResponse.
type AppleActivateRequest struct {
	AttemptID      string `json:"attempt_id"`
	AppAttestKeyID string `json:"app_attest_key_id"`
	AssertionB64   string `json:"assertion_b64"`
	ProofB64       string `json:"proof_b64"`
}

const (
	appleAttestDomain   = "cilock-node-app-attest-v1\x00"
	appleActivateDomain = "cilock-node-apple-activate-v1\x00"
)

// AppleAttestChallenge is the challenge the node's App Attest attestation
// binds, inside the helper's clientDataHash over the node key (section
// 10.3): SHA256(domain || tenant id (16 bytes) || SHA256(node SPKI)). The
// tenant in it means an attestation posted to one tenant does not verify in
// another.
func AppleAttestChallenge(tenantID [16]byte, nodeSPKISHA256 [32]byte) []byte {
	h := sha256.New()
	h.Write([]byte(appleAttestDomain))
	h.Write(tenantID[:])
	h.Write(nodeSPKISHA256[:])
	return h.Sum(nil)
}

// AppleActivateChallenge is the challenge the activation's assertion binds,
// inside the helper's clientData beside the node key:
// SHA256(domain || attempt id (16 bytes) || nonce || SHA256(node SPKI)). It
// names the attempt, so an assertion cannot be spent on another activation,
// and the node key a second time, so the assertion vouches for that key alone.
func AppleActivateChallenge(attemptID [16]byte, nonce []byte, nodeSPKISHA256 [32]byte) []byte {
	h := sha256.New()
	h.Write(AppleProofMessage(attemptID, nonce))
	h.Write(nodeSPKISHA256[:])
	return h.Sum(nil)
}

// AppleProofMessage is what the node key signs to prove the caller holds it:
// domain || attempt id (16 bytes) || nonce. App Attest proves the helper chose
// the hash; this proves the caller holds the key the hash names.
func AppleProofMessage(attemptID [16]byte, nonce []byte) []byte {
	m := append([]byte(appleActivateDomain), attemptID[:]...)
	return append(m, nonce...)
}
