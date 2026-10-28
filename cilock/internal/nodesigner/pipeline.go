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

package nodesigner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/platformfulcio"
	"github.com/aflock-ai/rookery/plugins/signers/fulcio"
)

// Identity is one credential exchange's answer: the short-lived Fulcio
// token, the SPIFFE ID it signs under, and the Archivista upload bearer.
// Cached is set when Exchange answered from the node's token cache rather
// than a new exchange, so a refusal of the token is worth one fresh try.
type Identity struct {
	Token, SPIFFEID, UploadToken string
	Cached                       bool
}

// ThrottledError is Exchange declining to ask the platform because it is
// rate-limiting this principal's exchanges; RetryAfter is the wait left.
type ThrottledError struct{ RetryAfter time.Duration }

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("the platform is rate-limiting credential exchanges; retry after %s", e.RetryAfter)
}

// leafMinValidity is how long a cached leaf must still be valid to sign
// with (section 5.2 step 1).
const leafMinValidity = 2 * time.Minute

// Pipeline is the Backend of section 5.2: the launch's agent principal is
// exchanged for a token, Fulcio certifies the launch's in-memory session key
// under that principal, the statement is signed and stamped by the platform
// TSA, and the envelope is uploaded with the principal's bearer. Nothing
// leaves it that was not stored as exactly the bytes returned.
type Pipeline struct {
	// Exchange trades the stored credential of principal for an Identity.
	// The node wires auth.ExchangeAgentCredential over its custody store.
	Exchange func(ctx context.Context, principal string) (Identity, error)
	// Invalidate, when set, drops whatever Exchange cached for principal. The
	// pipeline calls it when Fulcio or Archivista refuses what Exchange gave.
	Invalidate func(principal string)
	// Leaf requests a Fulcio leaf for key under token: the fulcio signer
	// provider with WithSessionKey.
	Leaf func(ctx context.Context, token string, key *ecdsa.PrivateKey) (*cryptoutil.X509Signer, error)
	TSA  timestamp.Timestamper
	// Upload stores env with bearer and returns the gitoid Archivista answered.
	Upload func(ctx context.Context, bearer string, env dsse.Envelope) (string, error)
	Now    func() time.Time

	mu     sync.Mutex
	leaves map[string]leaf // launch ID -> its current leaf
}

type leaf struct {
	signer *cryptoutil.X509Signer
	bearer string
	cached bool // the bearer came from Exchange's cache
}

// Sign implements Backend.
func (p *Pipeline) Sign(ctx context.Context, l Launch, payloadType string, payload []byte) ([]byte, string, *nodeevidence.Refusal) {
	lf, r := p.leaf(ctx, l)
	if r != nil {
		return nil, "", r
	}
	tsa := &recordingTSA{inner: p.TSA}
	env, err := dsse.Sign(payloadType, bytes.NewReader(payload), dsse.SignWithSigners(lf.signer), dsse.SignWithTimestampers(tsa))
	switch {
	case tsa.err != nil || (err == nil && (len(env.Signatures) != 1 || len(env.Signatures[0].Timestamps) == 0)):
		return nil, "", &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerTimestamp, Message: "the platform TSA did not stamp the signature"}
	case err != nil:
		return nil, "", &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerIdentity, Message: "the session key could not sign the statement"}
	}
	body, err := json.Marshal(env)
	if err != nil {
		return nil, "", &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerUpload, Message: "the envelope could not be encoded"}
	}
	want := blobGitoid(body)
	got, err := p.upload(ctx, l, lf, env)
	if err != nil || strings.TrimPrefix(got, "gitoid:blob:sha256:") != want {
		return nil, "", &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerUpload, Message: "Archivista did not store exactly the signed envelope"}
	}
	return body, want, nil
}

// upload stores env under the leaf's bearer. A cached bearer Archivista
// refused (revoked or expired under the node) is forgotten and the same
// bytes uploaded once more under a fresh one, which the launch's leaf
// carries from then on.
func (p *Pipeline) upload(ctx context.Context, l Launch, lf leaf, env dsse.Envelope) (string, error) {
	got, err := p.Upload(ctx, lf.bearer, env)
	if err == nil || !lf.cached {
		return got, err
	}
	p.forget(l.Principal)
	id, xerr := p.Exchange(ctx, l.Principal)
	if xerr != nil || id.SPIFFEID != l.Principal || id.UploadToken == "" {
		return got, err
	}
	lf.bearer, lf.cached = id.UploadToken, false
	p.mu.Lock()
	if cur, ok := p.leaves[l.ID]; ok && cur.signer == lf.signer {
		p.leaves[l.ID] = lf
	}
	p.mu.Unlock()
	return p.Upload(ctx, lf.bearer, env)
}

// leaf is the launch's cached leaf while it has leafMinValidity left, or a
// new one: exchange, then a Fulcio leaf for the session key that names the
// launch's principal and nothing else.
func (p *Pipeline) leaf(ctx context.Context, l Launch) (leaf, *nodeevidence.Refusal) {
	now := p.now()
	p.mu.Lock()
	cached, ok := p.leaves[l.ID]
	p.mu.Unlock()
	if ok && now.Add(leafMinValidity).Before(cached.signer.Certificate().NotAfter) {
		return cached, nil
	}
	lf, err := p.newLeaf(ctx, l)
	var throttled *ThrottledError
	if errors.As(err, &throttled) {
		return leaf{}, &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerThrottled,
			Message:           "the platform is rate-limiting this node's credential exchanges; retry after retry_after_seconds",
			RetryAfterSeconds: max(1, int(math.Ceil(throttled.RetryAfter.Seconds())))}
	}
	if err != nil {
		return leaf{}, &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerIdentity,
			Message: err.Error() + "; check `cilock node status` and re-enroll the agent into node custody if its principal was revoked or expired"}
	}
	p.mu.Lock()
	if p.leaves == nil {
		p.leaves = map[string]leaf{}
	}
	for k, v := range p.leaves { // a launch's leaves outlive it by at most their validity
		if !now.Before(v.signer.Certificate().NotAfter) {
			delete(p.leaves, k)
		}
	}
	p.leaves[l.ID] = lf
	p.mu.Unlock()
	return lf, nil
}

// newLeaf exchanges the launch's principal and has Fulcio certify its session
// key. Every error is constant text: the exchange's own answer, which can
// carry server-chosen bytes, never reaches the agent.
func (p *Pipeline) newLeaf(ctx context.Context, l Launch) (leaf, error) {
	if l.SessionKey == nil || l.Principal == "" {
		return leaf{}, errors.New("the launch has no session key or principal")
	}
	for retried := false; ; retried = true {
		id, err := p.Exchange(ctx, l.Principal)
		var throttled *ThrottledError
		if errors.As(err, &throttled) {
			return leaf{}, throttled
		}
		if err != nil {
			return leaf{}, errors.New("the agent principal's credential exchange failed")
		}
		if id.SPIFFEID != l.Principal || id.Token == "" || id.UploadToken == "" {
			return leaf{}, errors.New("the credential exchange answered for another principal or without a token")
		}
		s, err := p.Leaf(ctx, id.Token, l.SessionKey)
		if err != nil || s == nil || s.Certificate() == nil {
			// The token may be what Fulcio refused: forget it, and if it came
			// from the cache, exchange afresh once.
			p.forget(l.Principal)
			if id.Cached && !retried {
				continue
			}
			return leaf{}, errors.New("no Fulcio leaf was issued for the session key")
		}
		if err := leafNames(s.Certificate(), l); err != nil {
			return leaf{}, err
		}
		return leaf{signer: s, bearer: id.UploadToken, cached: id.Cached}, nil
	}
}

func (p *Pipeline) forget(principal string) {
	if p.Invalidate != nil {
		p.Invalidate(principal)
	}
}

// leafNames requires the leaf to certify the session key under exactly the
// principal: one URI SAN, the principal's, and the session key's public key.
func leafNames(cert *x509.Certificate, l Launch) error {
	if len(cert.URIs) != 1 || cert.URIs[0].String() != l.Principal {
		return errors.New("the Fulcio leaf does not name exactly the launch's principal")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&l.SessionKey.PublicKey) {
		return errors.New("the Fulcio leaf certifies another key than the launch's session key")
	}
	return nil
}

func (p *Pipeline) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// recordingTSA remembers whether the TSA failed, so a TSA outage is told
// apart from a signing failure.
type recordingTSA struct {
	inner timestamp.Timestamper
	err   error
}

func (t *recordingTSA) Timestamp(ctx context.Context, r io.Reader) ([]byte, error) {
	if t.inner == nil {
		t.err = errors.New("no TSA is configured")
		return nil, t.err
	}
	b, err := t.inner.Timestamp(ctx, r)
	if err == nil && len(b) == 0 {
		err = errors.New("the TSA answered no token")
	}
	t.err = err
	return b, err
}

// FulcioLeaf is Pipeline.Leaf against the platform's Fulcio: a leaf for the
// session key, which the provider already refuses to return for any other
// key (fulcio.go, WithSessionKey). It speaks Fulcio's HTTP API, as the
// platform ingress serves no gRPC (platformfulcio).
func FulcioLeaf(fulcioURL string) func(ctx context.Context, token string, key *ecdsa.PrivateKey) (*cryptoutil.X509Signer, error) {
	return func(ctx context.Context, token string, key *ecdsa.PrivateKey) (*cryptoutil.X509Signer, error) {
		s, err := platformfulcio.Provider(fulcio.WithFulcioURL(fulcioURL), fulcio.WithToken(token), fulcio.WithSessionKey(key)).Signer(ctx)
		if err != nil {
			return nil, err
		}
		x, ok := s.(*cryptoutil.X509Signer)
		if !ok {
			return nil, errors.New("fulcio returned no certificate-backed signer")
		}
		return x, nil
	}
}

// ArchivistaUpload is Pipeline.Upload against the platform's Archivista,
// authenticated by the principal's own upload bearer.
func ArchivistaUpload(archivistaURL string) func(ctx context.Context, bearer string, env dsse.Envelope) (string, error) {
	return func(ctx context.Context, bearer string, env dsse.Envelope) (string, error) {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+bearer)
		return archivista.New(archivistaURL, archivista.WithHeaders(h)).Store(ctx, env)
	}
}

// blobGitoid is the hex sha256 git blob id Archivista gives exactly b.
func blobGitoid(b []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
