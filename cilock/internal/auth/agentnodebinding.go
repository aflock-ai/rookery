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

package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// The agent's half of binding an agent to an approved node (platform door
// POST /api/node/agent-binding, judge-api handlers_node_agent_binding.go).
// The node's half is a proof signed by its TPM-backed key naming this agent
// (internal/nodevouch). The platform believes the placement only on BOTH, and
// shows it, and nothing else: no gate reads it.

// AgentNodeBindingPath is the door, and the htu a device-key agent proof names.
const AgentNodeBindingPath = "/api/node/agent-binding"

// NodeVoucher is the node's half, one JSON line: the node key's proof over a
// platform nonce, naming the agent it vouches for.
type NodeVoucher struct {
	TenantID       string `json:"tenant_id"`
	RegistrationID string `json:"registration_id"`
	AgentID        string `json:"agent_id"`
	NodeNonce      string `json:"node_nonce"`
	NodeProof      string `json:"node_proof"`
}

// NodeBinding is the platform's answer to an accepted binding.
type NodeBinding struct {
	AgentID        string `json:"agent_id"`
	NodeApprovalID string `json:"node_approval_id"`
	BoundAt        string `json:"bound_at"`
}

// AgentNodeBindingDigest is agentNodeBindingDigest on the platform: sha256 over
// "agent-node-binding/v1\n<tenant>\n<agent>\n<registration>", rendered
// "sha256:<hex>". The golden vector is pinned on both sides.
func AgentNodeBindingDigest(tenantID, agentID, registrationID string) string {
	text := strings.Join([]string{"agent-node-binding/v1", tenantID, agentID, registrationID}, "\n")
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// checkBindable refuses, before any request, a voucher that is not this
// agent's, a credential this door does not take, and a platform the
// credential was not enrolled with (it is never sent anywhere else).
func checkBindable(platformURL string, cred AgentCredential, v NodeVoucher) error {
	if v.AgentID != cred.AgentID || v.TenantID != cred.TenantID {
		return fmt.Errorf("the node's proof names agent %s of tenant %s, not this agent %s of tenant %s",
			v.AgentID, v.TenantID, cred.AgentID, cred.TenantID)
	}
	if v.RegistrationID == "" || v.NodeNonce == "" || v.NodeProof == "" {
		return errors.New("the node's proof is missing its registration, nonce or proof")
	}
	if cred.IsWorkload() {
		return errors.New("a workload agent has no credential the node binding door takes")
	}
	if NormalizeURL(cred.PlatformURL) != NormalizeURL(platformURL) {
		return fmt.Errorf("this agent is enrolled with %s, not %s; its credential is not sent there", NormalizeURL(cred.PlatformURL), NormalizeURL(platformURL))
	}
	return nil
}

// agentCredentialFields is the agent's half of the request: a device-key
// proof over the binding digest, or the bearer refresh credential.
func agentCredentialFields(platformURL, endpoint string, cred AgentCredential, registrationID string) (map[string]string, error) {
	if !cred.IsDeviceBound() {
		return map[string]string{"refresh_credential": cred.RefreshCredential}, nil
	}
	signer, closeKey, err := openAgentDeviceKey(cred)
	if err != nil {
		return nil, err
	}
	defer closeKey()
	nonce, err := fetchAgentExchangeNonce(platformURL, cred)
	if err != nil {
		return nil, err
	}
	proof, err := signAgentExchangeProof(signer, endpoint, nonce, cred.AgentID,
		AgentNodeBindingDigest(cred.TenantID, cred.AgentID, registrationID), time.Now())
	if err != nil {
		return nil, err
	}
	return map[string]string{"nonce": nonce, "proof": proof}, nil
}

// BindAgentToNode presents v, the node's proof, with cred, this agent's own
// credential, at the platform's binding door.
func BindAgentToNode(platformURL string, cred AgentCredential, v NodeVoucher) (NodeBinding, error) {
	if err := checkBindable(platformURL, cred, v); err != nil {
		return NodeBinding{}, err
	}
	endpoint := strings.TrimRight(NormalizeURL(platformURL), "/") + AgentNodeBindingPath
	fields, err := agentCredentialFields(platformURL, endpoint, cred, v.RegistrationID)
	if err != nil {
		return NodeBinding{}, err
	}
	fields["tenant_id"], fields["registration_id"], fields["agent_id"] = v.TenantID, v.RegistrationID, v.AgentID
	fields["node_nonce"], fields["node_proof"] = v.NodeNonce, v.NodeProof
	body, err := json.Marshal(fields)
	if err != nil {
		return NodeBinding{}, err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return NodeBinding{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := agentExchangeClient.Do(req)
	if err != nil {
		return NodeBinding{}, fmt.Errorf("node binding at %s: %w", endpoint, err)
	}
	defer resp.Body.Close()                                 //nolint:errcheck // best-effort cleanup
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10)) //nolint:errcheck // diagnostic only
	if resp.StatusCode != http.StatusOK {
		return NodeBinding{}, fmt.Errorf("the platform refused the node binding (HTTP %d): %s. It needs the node's per-tenant exchange flag on, an approved node of this tenant, and this agent's own live credential",
			resp.StatusCode, redactCredential(strings.TrimSpace(string(raw)), cred))
	}
	var out NodeBinding
	if err := json.Unmarshal(raw, &out); err != nil || out.AgentID != cred.AgentID || out.NodeApprovalID == "" || out.BoundAt == "" {
		return NodeBinding{}, errors.New("the platform answered 200 but not with this agent's binding; nothing is shown as bound")
	}
	return out, nil
}
