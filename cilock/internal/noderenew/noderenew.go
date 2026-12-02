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

// Package noderenew is the node's half of node-bound principal renewal
// (#14972, docs/design/planned/node-principal-renewal.md): the node proves a
// renewal with its registered TPM key and opens the successor's credential
// with a seal key it made for the request. It keeps one request, byte for
// byte, until the platform gives a definitive answer or the successor's
// activation window has passed, so an answer lost after the platform
// committed is asked for again instead of stranding the node (section 4b).
package noderenew

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

const (
	// PathNonce and Path are the platform's two renewal doors.
	PathNonce = "/api/node/principal-renewal/nonce"
	Path      = "/api/node/principal-renewal"
	// ProofTyp is the one typ a renewal proof carries.
	ProofTyp = "node-renewal+jwt"
	// RetryWindow is the successor's activation window: a pending successor
	// nobody redeemed inside it is void, so its request is worth nothing.
	RetryWindow = 10 * time.Minute

	maxAnswer = 64 << 10
)

// ErrRefused is the platform's own refusal (401 agent_credential_rejected):
// definitive, so the request is dropped. Why is not the node's to know.
var ErrRefused = errors.New("the platform refused the renewal")

// Request is the renewal door's body.
type Request struct {
	TenantID       string `json:"tenant_id"`
	RegistrationID string `json:"registration_id"`
	AgentID        string `json:"agent_id"`
	Nonce          string `json:"nonce"`
	Proof          string `json:"proof"`
	SealPub        string `json:"seal_pub"`
	// SealKEM asks for the hybrid seal (suite 0x02), sent only to a platform
	// whose discovery lists it; its P-256 half is SealPub.
	SealKEM string `json:"seal_kem,omitempty"`
	State   string `json:"state"`
}

// claims is the proof's payload; the door requires every one.
type claims struct {
	Nonce          string `json:"nonce"`
	Htm            string `json:"htm"`
	Htu            string `json:"htu"`
	Iat            int64  `json:"iat"`
	RegistrationID string `json:"registration_id"`
	AgentID        string `json:"agent_id"`
	SealPubSHA256  string `json:"seal_pub_sha256"`
}

// Renewed is the successor: its ids, expiry and opened credential.
type Renewed struct {
	TenantID    string
	AgentID     string
	DisplayName string
	ExpiresAt   time.Time
	Credential  string
}

// Renewer renews one node's principal. It is safe for concurrent use; one
// renewal is in flight at a time.
type Renewer struct {
	BaseURL string
	HTTP    *http.Client
	Now     func() time.Time

	mu   sync.Mutex
	kept *kept
}

// kept is the request the platform has not definitively answered.
type kept struct {
	base, tenant, reg, agent string
	body                     []byte
	seal                     *auth.SealKey
	madeAt                   time.Time
}

func (r *Renewer) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Renewer) client() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Renew renews agentID, the node's principal on registration reg in tenant,
// proving it with node, the registered key. Only the door's own refusal
// (ErrRefused, or its invalid_request) and an answer that opens drop the
// request; anything else keeps it for the next call, within RetryWindow.
func (r *Renewer) Renew(ctx context.Context, node crypto.Signer, tenant, reg, agentID string) (*Renewed, error) {
	if err := config.RequireSecurePlatformURL(r.BaseURL); err != nil {
		return nil, err
	}
	base := strings.TrimRight(r.BaseURL, "/")
	r.mu.Lock()
	defer r.mu.Unlock()
	k := r.kept
	if k == nil || k.base != base || k.tenant != tenant || k.reg != reg || k.agent != agentID || !r.now().Before(k.madeAt.Add(RetryWindow)) {
		r.kept = nil
		var err error
		if k, err = r.request(ctx, node, base, tenant, reg, agentID); err != nil {
			return nil, err
		}
		r.kept = k
	}
	status, answer, err := r.post(ctx, base+Path, k.body)
	if err != nil {
		return nil, fmt.Errorf("renewing the node's principal (the request is kept for a retry): %w", err)
	}
	switch {
	case status == http.StatusOK:
		// Dropped only once the answer opens: a 200 that does not decode,
		// names another renewal or does not open delivered nothing, and the
		// platform may well have committed, so its stored answer is asked
		// for again with the same bytes.
		renewed, err := open(answer, k)
		if err != nil {
			return nil, fmt.Errorf("%w (the request is kept for a retry)", err)
		}
		r.kept = nil
		return renewed, nil
	case definitive(status, answer):
		r.kept = nil
		if status == http.StatusUnauthorized {
			return nil, ErrRefused
		}
		return nil, fmt.Errorf("the platform answered the renewal HTTP %d: %s", status, answer)
	}
	return nil, fmt.Errorf("the platform answered the renewal HTTP %d (the request is kept for a retry)", status)
}

// request asks for a nonce and builds and signs a new request.
func (r *Renewer) request(ctx context.Context, node crypto.Signer, base, tenant, reg, agentID string) (*kept, error) {
	// The seal suite is settled before a nonce is spent; an unreadable
	// discovery asks for nothing (#24618).
	hybrid, err := config.HybridEnrollmentSeal(base)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{"tenant_id": tenant, "registration_id": reg})
	if err != nil {
		return nil, err
	}
	status, raw, err := r.post(ctx, base+PathNonce, body)
	if err != nil {
		return nil, fmt.Errorf("asking for a renewal nonce: %w", err)
	}
	var n struct {
		Nonce string `json:"nonce"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &n) != nil || n.Nonce == "" {
		return nil, fmt.Errorf("asking for a renewal nonce: the platform answered HTTP %d", status)
	}
	seal, err := auth.NewSealKey()
	if err != nil {
		return nil, err
	}
	now := r.now()
	sealSum := sha256.Sum256([]byte(seal.PublicKeyB64()))
	payload, err := json.Marshal(claims{
		Nonce: n.Nonce, Htm: http.MethodPost, Htu: base + Path, Iat: now.Unix(),
		RegistrationID: reg, AgentID: agentID, SealPubSHA256: hex.EncodeToString(sealSum[:]),
	})
	if err != nil {
		return nil, err
	}
	proof, err := agentdevicekey.SignCompactES256(node, ProofTyp, payload)
	if err != nil {
		return nil, fmt.Errorf("signing the renewal with the node key: %w", err)
	}
	req := Request{
		TenantID: tenant, RegistrationID: reg, AgentID: agentID,
		Nonce: n.Nonce, Proof: proof, SealPub: seal.PublicKeyB64(), State: seal.State(),
	}
	if hybrid {
		req.SealKEM = seal.OfferHybrid()
	}
	body, err = json.Marshal(req)
	if err != nil {
		return nil, err
	}
	return &kept{base: base, tenant: tenant, reg: reg, agent: agentID, body: body, seal: seal, madeAt: now}, nil
}

func (r *Renewer) post(ctx context.Context, url string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return 0, nil, err
	}
	if len(raw) > maxAnswer {
		return 0, nil, errors.New("the platform's answer is larger than any renewal answer")
	}
	return resp.StatusCode, raw, nil
}

// definitive: the door itself refused (its 401 body) or could not read the
// request (its 400 body). Resending the same bytes cannot change either. Any
// other answer, a bare 401 from a proxy included, decided nothing.
func definitive(status int, body []byte) bool {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil {
		return false
	}
	return status == http.StatusUnauthorized && e.Error == "agent_credential_rejected" ||
		status == http.StatusBadRequest && e.Error == "invalid_request"
}

// open admits an answer only for this request's tenant and a principal
// other than the one renewed, and opens it with the request's seal key.
// Nothing it refuses is returned.
func open(answer []byte, k *kept) (*Renewed, error) {
	var e struct {
		TenantID         string    `json:"tenant_id"`
		AgentID          string    `json:"agent_id"`
		DisplayName      string    `json:"display_name"`
		ExpiresAt        time.Time `json:"expires_at"`
		EphemeralPub     string    `json:"ephemeral_pub"`
		SealedCredential string    `json:"sealed_credential"`
	}
	if err := json.Unmarshal(answer, &e); err != nil {
		return nil, fmt.Errorf("the renewal answer does not decode: %w", err)
	}
	if e.TenantID != k.tenant || e.AgentID == "" || e.AgentID == k.agent || e.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("the renewal answer names tenant %q and principal %q, not a successor of %s in tenant %s; nothing was stored",
			e.TenantID, e.AgentID, k.agent, k.tenant)
	}
	credential, err := k.seal.Open(e.EphemeralPub, e.SealedCredential)
	if err != nil {
		return nil, errors.New("the renewed credential could not be opened; nothing was stored")
	}
	return &Renewed{TenantID: e.TenantID, AgentID: e.AgentID, DisplayName: e.DisplayName, ExpiresAt: e.ExpiresAt, Credential: credential}, nil
}
