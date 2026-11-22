// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// A device-bound principal's federation proof
// (docs/design/planned/agent-federation-proof-of-possession.md §3.5). The
// platform side is judge-api cmd/server/cmd/handlers_agent_federation.go: the
// proof is the exchange's proof with htu the federation door and a digest
// that commits to the tenant, the agent and the audience. cilock signs it and
// stops there: it never calls the federation door and never sees the token.

// agentFederationPath is the door the proof names (agentFederationPath there).
const agentFederationPath = "/api/agent/federation-token"

// FederationProof is the one JSON line `cilock agent federation-proof` writes.
type FederationProof struct {
	TenantID string `json:"tenant_id"`
	AgentID  string `json:"agent_id"`
	Nonce    string `json:"nonce"`
	Proof    string `json:"proof"`
}

// AgentFederationDigest is agentFederationDigest on the platform: sha256 over
// "agent-federation-token/v1\n<tenant>\n<agent>\n<audience>", rendered
// "sha256:<hex>". The golden vector is pinned on both sides.
func AgentFederationDigest(tenantID, agentID, audience string) string {
	text := strings.Join([]string{"agent-federation-token/v1", tenantID, agentID, audience}, "\n")
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// SignAgentFederationProof signs a 60-second, single-use federation proof for
// one audience with cred's device key. A bearer principal is refused before
// any key is opened or nonce spent: it has no key, and the platform takes its
// refresh credential at the door directly.
func SignAgentFederationProof(platformURL string, cred AgentCredential, audience string) (FederationProof, error) {
	if cred.CredentialKind != CredentialKindDeviceKey {
		return FederationProof{}, fmt.Errorf("agent %s holds a bearer credential, not a device key; only a device-bound principal signs a federation proof", cred.AgentID)
	}
	// The digest is defined over lines, so an audience with a line break could
	// stand for another tenant or agent. The platform's allowlist has none.
	if audience == "" || strings.ContainsAny(audience, "\r\n") {
		return FederationProof{}, errors.New("--audience must be one non-empty line")
	}
	signer, closeKey, err := openAgentDeviceKey(cred)
	if err != nil {
		return FederationProof{}, err
	}
	defer closeKey()
	nonce, err := fetchAgentExchangeNonce(platformURL, cred)
	if err != nil {
		return FederationProof{}, err
	}
	htu := strings.TrimRight(NormalizeURL(platformURL), "/") + agentFederationPath
	proof, err := signAgentExchangeProof(signer, htu, nonce, cred.AgentID,
		AgentFederationDigest(cred.TenantID, cred.AgentID, audience), time.Now())
	if err != nil {
		return FederationProof{}, err
	}
	return FederationProof{TenantID: cred.TenantID, AgentID: cred.AgentID, Nonce: nonce, Proof: proof}, nil
}
