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

package buildergrant

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

const (
	// PathNonce is the node doors' nonce; Path is G9's door (cilockd-builder-grant-p2.md §7.3).
	PathNonce = "/api/node/exchange-nonce"
	Path      = "/api/node/builder-grant/self"
	// ProofTyp differs from every other node door's, so a proof for one never opens another.
	ProofTyp = "node-builder-grant+jwt"
	// jsonRegistrationID names the registration in the nonce query, the request and the proof's claims.
	jsonRegistrationID = "registration_id"
)

// Door reads the node's own grant through G9 with its registered TPM key: a nonce, a proof by the node key over the
// nonce, this door's URL and the registration, and the answer. It holds no token and writes nothing to the host.
type Door struct {
	BaseURL                string
	HTTP                   *http.Client
	Node                   crypto.Signer
	Tenant, RegistrationID string
	Now                    func() time.Time
}

// Fetch is one read through the door, as a Fetch.
func (d *Door) Fetch(ctx context.Context) ([]byte, bool, error) {
	if err := config.RequireSecurePlatformURL(d.BaseURL); err != nil {
		return nil, false, err
	}
	base := strings.TrimRight(d.BaseURL, "/")
	nonce, err := d.nonce(ctx, base)
	if err != nil {
		return nil, false, err
	}
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	claims, err := json.Marshal(map[string]any{"nonce": nonce, "htm": http.MethodPost, "htu": base + Path,
		"iat": now().Unix(), jsonRegistrationID: d.RegistrationID})
	if err != nil {
		return nil, false, err
	}
	proof, err := agentdevicekey.SignCompactNode(d.Node, ProofTyp, claims)
	if err != nil {
		return nil, false, fmt.Errorf("builder grant: signing the door's proof with the node key: %w", err)
	}
	body, err := json.Marshal(map[string]string{"tenant_id": d.Tenant, jsonRegistrationID: d.RegistrationID, "nonce": nonce, "proof": proof})
	if err != nil {
		return nil, false, err
	}
	status, raw, err := d.do(ctx, http.MethodPost, base+Path, body)
	switch {
	case err != nil:
		return nil, false, fmt.Errorf("builder grant: %w", err)
	case status == http.StatusNotFound:
		return nil, false, nil
	case status != http.StatusOK:
		return nil, false, fmt.Errorf("builder grant: the platform answered HTTP %d", status)
	}
	return raw, true, nil
}

func (d *Door) nonce(ctx context.Context, base string) (string, error) {
	q := url.Values{"tenant_id": {d.Tenant}, jsonRegistrationID: {d.RegistrationID}}
	status, raw, err := d.do(ctx, http.MethodGet, base+PathNonce+"?"+q.Encode(), nil)
	if err != nil {
		return "", fmt.Errorf("builder grant: asking for a nonce: %w", err)
	}
	var n struct {
		Nonce string `json:"nonce"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &n) != nil || n.Nonce == "" {
		return "", fmt.Errorf("builder grant: asking for a nonce: the platform answered HTTP %d", status)
	}
	return n.Nonce, nil
}

// do sends one request and reads at most boundaryjudge.MaxEnvelope of the answer; a longer answer is an error.
func (d *Door) do(ctx context.Context, method, target string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// A copy, so a caller's client keeps its transport and timeout but never follows a redirect, and is not changed.
	c := http.Client{Timeout: 30 * time.Second}
	if d.HTTP != nil {
		c = *d.HTTP
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, boundaryjudge.MaxEnvelope+1))
	if err != nil {
		return 0, nil, err
	}
	if len(raw) > boundaryjudge.MaxEnvelope {
		return 0, nil, fmt.Errorf("the answer is over %d bytes", boundaryjudge.MaxEnvelope)
	}
	return resp.StatusCode, raw, nil
}
