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

// Package nodeleaf is the node's half of node SPIFFE issuance (N5, #14678,
// docs/design/planned/alps2-node-spiffe.md 3.3): the node proves a fresh
// platform nonce with its registered TPM key, exchanges the proof for a token
// whose subject is its node ID, and asks Fulcio for a short-lived leaf that
// certifies the same TPM key. Source caches that leaf while at least
// MinValidity of it remains and exchanges again otherwise; it never renews a
// leaf in place.
//
// The token does not bind the leaf to the key (Fulcio binds the leaf to the
// key that signs the CSR), so this package checks what it can: the answer names
// a node of this tenant, the leaf certifies the node key and its one URI SAN is
// that ID. B1b to B1d (N6) are the verifier's own checks and do not rest on
// these.
package nodeleaf

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/platformfulcio"
	"github.com/aflock-ai/rookery/plugins/signers/fulcio"
)

const (
	// PathNonce and Path are the platform's two node exchange doors.
	PathNonce = "/api/node/exchange-nonce"
	Path      = "/api/node/credential-exchange"
	// ProofTyp is the one typ an exchange proof carries; the renewal door's
	// differs, so a proof for one never verifies at the other.
	ProofTyp = "node-exchange+jwt"
	// MinValidity is the least life a cached leaf has left when it is handed out.
	MinValidity = 2 * time.Minute

	maxAnswer = 64 << 10
)

// Source hands out the node's leaf signer. It is safe for concurrent use; at
// most one exchange is in flight, and callers that arrive meanwhile wait for
// it as long as their own context allows. The first leaf fixes the identity
// fields (the URLs, Node's public key, Tenant and RegistrationID); a call after
// any of them changed is refused.
type Source struct {
	// BaseURL is the platform; FulcioURL is its Fulcio (from discovery).
	BaseURL, FulcioURL string
	HTTP               *http.Client
	// Node is the registered TPM key, RegistrationID its registration and
	// Tenant the registration's tenant.
	Node                   crypto.Signer
	Tenant, RegistrationID string
	Now                    func() time.Time

	once  sync.Once
	turn  chan struct{} // one holder at a time; guards the fields below
	fixed *identity     // set by the first leaf
	leaf  cryptoutil.Signer
	from  time.Time // the held leaf's NotBefore
	exp   time.Time // and its NotAfter
}

// identity is what a Source's leaves are for.
type identity struct {
	base, fulcio, tenant, registration string
	node                               interface{ Equal(crypto.PublicKey) bool }
}

func (s *Source) identity() (identity, error) {
	if s.Node == nil {
		return identity{}, errors.New("the node leaf source has no node key")
	}
	node, ok := s.Node.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return identity{}, errors.New("the node key's public half cannot be compared")
	}
	return identity{base: s.BaseURL, fulcio: s.FulcioURL, tenant: s.Tenant, registration: s.RegistrationID, node: node}, nil
}

func (a identity) same(b identity) bool {
	return a.base == b.base && a.fulcio == b.fulcio && a.tenant == b.tenant && a.registration == b.registration &&
		a.node.Equal(b.node)
}

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Source) client() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Leaf returns a signer whose certificate is a leaf of the node ID with at
// least MinValidity left, exchanging for a new one when it holds none. Nothing
// failed is cached.
func (s *Source) Leaf(ctx context.Context) (cryptoutil.Signer, error) {
	// The token is redeemable for a leaf under another key, so neither the
	// platform nor Fulcio is reached in clear.
	for _, u := range []string{s.BaseURL, s.FulcioURL} {
		if err := config.RequireSecurePlatformURL(u); err != nil {
			return nil, err
		}
	}
	s.once.Do(func() { s.turn = make(chan struct{}, 1) })
	select {
	case s.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.turn }()
	id, err := s.identity()
	if err != nil {
		return nil, err
	}
	if s.fixed != nil && !s.fixed.same(id) {
		return nil, errors.New("the node leaf source's platform, Fulcio, node key, tenant or registration changed after its first leaf")
	}
	if s.leaf != nil && validNow(s.now(), s.from, s.exp) {
		return s.leaf, nil
	}
	s.leaf, s.from, s.exp = nil, time.Time{}, time.Time{}
	base := strings.TrimRight(s.BaseURL, "/")
	spiffeID, token, err := s.exchange(ctx, base)
	if err != nil {
		return nil, err
	}
	leaf, err := fulcioLeaf(ctx, s, spiffeID, token)
	if err != nil {
		return nil, err
	}
	if s.fixed == nil {
		s.fixed = &id
	}
	s.leaf, s.from, s.exp = leaf.signer, leaf.notBefore, leaf.notAfter
	return s.leaf, nil
}

// jsonRegistrationID is the registration's name in the door's query, request
// and proof claims.
const jsonRegistrationID = "registration_id"

// nonce asks the platform for one exchange nonce.
func (s *Source) nonce(ctx context.Context, base string) (string, error) {
	q := url.Values{"tenant_id": {s.Tenant}, jsonRegistrationID: {s.RegistrationID}}
	status, raw, err := s.do(ctx, http.MethodGet, base+PathNonce+"?"+q.Encode(), nil)
	if err != nil {
		return "", fmt.Errorf("asking for a node exchange nonce: %w", err)
	}
	var n struct {
		Nonce string `json:"nonce"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &n) != nil || n.Nonce == "" {
		return "", fmt.Errorf("asking for a node exchange nonce: the platform answered HTTP %d", status)
	}
	return n.Nonce, nil
}

// exchange is section 3.3: a nonce, a proof by the node key, the token.
func (s *Source) exchange(ctx context.Context, base string) (spiffeID, token string, err error) {
	nonce, err := s.nonce(ctx, base)
	if err != nil {
		return "", "", err
	}
	payload, err := json.Marshal(map[string]any{"nonce": nonce, "htm": http.MethodPost, "htu": base + Path,
		"iat": s.now().Unix(), jsonRegistrationID: s.RegistrationID})
	if err != nil {
		return "", "", err
	}
	proof, err := agentdevicekey.SignCompactES256(s.Node, ProofTyp, payload)
	if err != nil {
		return "", "", fmt.Errorf("signing the node exchange with the node key: %w", err)
	}
	body, err := json.Marshal(map[string]string{"tenant_id": s.Tenant, jsonRegistrationID: s.RegistrationID, "nonce": nonce, "proof": proof})
	if err != nil {
		return "", "", err
	}
	status, raw, err := s.do(ctx, http.MethodPost, base+Path, body)
	if err != nil {
		return "", "", fmt.Errorf("exchanging the node credential: %w", err)
	}
	if status == http.StatusUnauthorized {
		return "", "", errors.New("the platform refused the node credential exchange (flag off, registration not live, or EK approval revoked)")
	}
	return s.admitAnswer(status, raw)
}

// admitAnswer is the exchange's answer, believed only when it names a node of
// this tenant.
func (s *Source) admitAnswer(status int, raw []byte) (spiffeID, token string, err error) {
	var a struct {
		SPIFFEID string `json:"spiffe_id"`
		Token    string `json:"token"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &a) != nil || a.SPIFFEID == "" || a.Token == "" {
		return "", "", fmt.Errorf("exchanging the node credential: the platform answered HTTP %d", status)
	}
	_, tenant, _, ok := nodeevidence.ParseNodeSPIFFEID(a.SPIFFEID)
	if !ok {
		return "", "", fmt.Errorf("the platform answered %q, which is not a node SPIFFE ID", a.SPIFFEID)
	}
	if tenant != s.Tenant {
		return "", "", fmt.Errorf("the platform answered a node of tenant %s, not %s", tenant, s.Tenant)
	}
	return a.SPIFFEID, a.Token, nil
}

// fulcioLeaf requests the leaf for the node key and admits it only when it
// certifies that key (WithSigner), names the node ID as its one URI SAN, and
// lives long enough to be cached.
func fulcioLeaf(ctx context.Context, s *Source, spiffeID, token string) (*heldLeaf, error) {
	signer, err := platformfulcio.Provider(fulcio.WithFulcioURL(s.FulcioURL), fulcio.WithToken(token), fulcio.WithSigner(s.Node)).Signer(ctx)
	if err != nil {
		return nil, fmt.Errorf("requesting the node leaf: %w", err)
	}
	b, ok := signer.(cryptoutil.TrustBundler)
	if !ok || b.Certificate() == nil {
		return nil, errors.New("the node leaf carries no certificate")
	}
	cert := b.Certificate()
	if len(cert.URIs) != 1 || cert.URIs[0].String() != spiffeID || len(cert.DNSNames)+len(cert.EmailAddresses)+len(cert.IPAddresses) != 0 {
		return nil, fmt.Errorf("the node leaf's SAN is not exactly %s", spiffeID)
	}
	if !validNow(s.now(), cert.NotBefore, cert.NotAfter) {
		return nil, fmt.Errorf("the node leaf's validity, %s to %s, does not cover now with the %s a leaf must keep",
			cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339), MinValidity)
	}
	return &heldLeaf{signer: signer, notBefore: cert.NotBefore, notAfter: cert.NotAfter}, nil
}

// heldLeaf is an admitted leaf and the end of its validity.
type heldLeaf struct {
	signer              cryptoutil.Signer
	notBefore, notAfter time.Time
}

// validNow is whether a leaf valid from..to covers now, with MinValidity to
// spare. A node whose clock is behind the issuer's, or steps back past a held
// leaf's NotBefore, gets no leaf here: a receipt it signs would predate the
// certificate that vouches for it.
func validNow(now, from, to time.Time) bool {
	return !now.Before(from) && !now.Add(MinValidity).After(to)
}

func (s *Source) do(ctx context.Context, method, target string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return 0, nil, err
	}
	if len(raw) > maxAnswer {
		return 0, nil, errors.New("the platform's answer is larger than any node exchange answer")
	}
	return resp.StatusCode, raw, nil
}
