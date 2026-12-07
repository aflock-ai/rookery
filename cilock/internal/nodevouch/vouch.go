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

// Package nodevouch is the node's half of binding an agent to an approved node:
// the node signs, with its TPM-held node key, a short proof that names one
// agent, over a fresh platform nonce. The platform shows the agent under the
// node only when it ALSO receives that agent's own credential
// (auth.BindAgentToNode), so this proof alone places nothing, and it is
// single-use and a minute old at most.
package nodevouch

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

const (
	// PathNonce is the platform's node nonce door, shared with the exchange.
	PathNonce = "/api/node/exchange-nonce"
	// ProofTyp is the one typ a binding proof carries; every other node door's
	// differs, so a proof for one never verifies at another.
	ProofTyp = "node-agent-binding+jwt"

	maxAnswer = 64 << 10
)

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Vouch asks the platform for a nonce for this node's registration and signs a
// proof naming agentID with node, the node key. tenant and registration come
// from the node's own enrollment record, never from the caller's flags.
func Vouch(ctx context.Context, hc *http.Client, platformURL, tenant, registration, agentID string, node crypto.Signer, now time.Time) (auth.NodeVoucher, error) {
	if !canonicalUUID.MatchString(agentID) || !canonicalUUID.MatchString(tenant) || !canonicalUUID.MatchString(registration) {
		return auth.NodeVoucher{}, errors.New("the agent, tenant and registration must be canonical lowercase UUIDs")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	base := strings.TrimRight(auth.NormalizeURL(platformURL), "/")
	nonce, err := fetchNonce(ctx, hc, base, tenant, registration)
	if err != nil {
		return auth.NodeVoucher{}, err
	}
	payload, err := json.Marshal(map[string]any{"nonce": nonce, "htm": http.MethodPost, "htu": base + auth.AgentNodeBindingPath,
		"iat": now.Unix(), "registration_id": registration, "agent_id": agentID})
	if err != nil {
		return auth.NodeVoucher{}, err
	}
	proof, err := agentdevicekey.SignCompactNode(node, ProofTyp, payload)
	if err != nil {
		return auth.NodeVoucher{}, fmt.Errorf("signing with the node key: %w", err)
	}
	return auth.NodeVoucher{TenantID: tenant, RegistrationID: registration, AgentID: agentID, NodeNonce: nonce, NodeProof: proof}, nil
}

func fetchNonce(ctx context.Context, hc *http.Client, base, tenant, registration string) (string, error) {
	q := url.Values{"tenant_id": {tenant}, "registration_id": {registration}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+PathNonce+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("asking for a node nonce: %w", err)
	}
	defer resp.Body.Close()                                    //nolint:errcheck // best-effort cleanup
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer)) //nolint:errcheck // a short read fails the decode below
	var n struct {
		Nonce string `json:"nonce"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &n) != nil || n.Nonce == "" {
		return "", fmt.Errorf("asking for a node nonce: the platform answered HTTP %d", resp.StatusCode)
	}
	return n.Nonce, nil
}
