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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// The trust a registered node judges its own grant under (docs/design/planned/cilockd-runner-sock-node-serve.md §2).

// TrustSource answers G5's trust for one read. A node's is read again on every refresh, so a rotated bundle and the
// registration verified under it reach the next read together.
type TrustSource func(context.Context) (Trust, error)

// TrustFromDiscovery is the platform's anchor, TSA and signer, bound the way cilockd's gate binds them
// (cigate.Source.trust): the self-signed CAs of the discovery trust bundle are the anchor (isSelfSignedCA: a
// rollover certificate whose names match but whose signature is the previous key's is not one), tsaPEM is the timestamp
// chain config.FetchTSACertChain already anchored to that bundle, and the signer is the published platform_signer. A
// platform that publishes no signer credits no grant (boundaryjudge.RegistrationFacts: no published identity, no
// credit). Node is left empty: it comes from the node's registration (NodeFromRegistration).
func TrustFromDiscovery(d *config.Discovery, tsaPEM []byte) (Trust, error) {
	if d == nil || d.Signing == nil || strings.TrimSpace(d.Signing.TrustBundlePEM) == "" {
		return Trust{}, errors.New("builder grant: the platform publishes no signing trust bundle")
	}
	ps := d.Signing.PlatformSigner
	if ps == nil || strings.TrimSpace(ps.SAN) == "" || strings.TrimSpace(ps.Issuer) == "" {
		return Trust{}, errors.New("builder grant: the platform publishes no platform signer, so no grant can be credited")
	}
	certs, err := pemCerts([]byte(d.Signing.TrustBundlePEM))
	if err != nil {
		return Trust{}, fmt.Errorf("builder grant: the trust bundle: %w", err)
	}
	var anchor []*x509.Certificate
	for _, c := range certs {
		if isSelfSignedCA(c) {
			anchor = append(anchor, c)
		}
	}
	if len(anchor) == 0 {
		return Trust{}, errors.New("builder grant: the trust bundle holds no root")
	}
	tsa, err := pemCerts(tsaPEM)
	if err != nil {
		return Trust{}, fmt.Errorf("builder grant: the timestamp chain: %w", err)
	}
	return Trust{Anchor: anchor, Signer: boundaryjudge.Signer{SAN: ps.SAN, Issuer: ps.Issuer},
		TSA: []timestamp.TimestampVerifier{timestamp.NewVerifier(timestamp.VerifyWithCerts(tsa))}}, nil
}

// isSelfSignedCA is a root: a CA whose issuer is its subject AND whose signature its own key verifies (the rule
// options.isSelfSignedRoot and the kyverno policy anchor apply). Matching names alone admit a CA rollover certificate
// signed by the previous key as an independent anchor.
func isSelfSignedCA(c *x509.Certificate) bool {
	return c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

func pemCerts(p []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, p = pem.Decode(p)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, errors.New("a block that is not a certificate")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("a certificate that does not parse")
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate")
	}
	return out, nil
}

// NodeFromRegistration is the node G5 compares a grant with: raw is the node's own registration envelope, whatever
// path it came by. Its gitoid must be wantGitoid (node.json's registration, the grant's subject), it must verify as
// the platform signer's under tr (boundaryjudge.RegistrationFacts), and its node must be a node SPIFFE ID of
// tenantID. Anything else is an error, and the caller holds no grant.
func NodeFromRegistration(raw []byte, wantGitoid, tenantID string, tr Trust) (boundaryjudge.GrantNode, error) {
	var none boundaryjudge.GrantNode
	if len(raw) > boundaryjudge.MaxEnvelope {
		return none, errors.New("builder grant: the node's registration is larger than any envelope")
	}
	env, gid, err := boundaryjudge.DecodeWithGitoid(raw)
	if err != nil {
		return none, fmt.Errorf("builder grant: the node's registration: %w", err)
	}
	if gid != wantGitoid {
		return none, fmt.Errorf("builder grant: the registration read is %s, not this node's %s", gid, wantGitoid)
	}
	f := boundaryjudge.RegistrationFacts(env, tr.Anchor, tr.Signer, tr.TSA)
	if !f.SignerChainsToAnchor {
		return none, fmt.Errorf("builder grant: the node's registration does not verify as the platform's: %s", strings.Join(f.Unverified, "; "))
	}
	if f.Subjects == nil {
		return none, errors.New("builder grant: the node's registration is not a node-registration statement")
	}
	n := f.Predicate.Node
	if _, t, _, ok := nodeevidence.ParseNodeSPIFFEID(n.SPIFFEID); !ok || t != tenantID || n.TenantID != tenantID {
		return none, fmt.Errorf("builder grant: the node's registration names node %q of tenant %q, not a node of %s", n.SPIFFEID, n.TenantID, tenantID)
	}
	return boundaryjudge.GrantNode{RegistrationGitoid: gid, TenantID: tenantID, NodeID: n.SPIFFEID}, nil
}

// RefreshTrusting is Refresh with the trust read inside it, under the same one-at-a-time lock, so a read under an
// older trust never lands after one under a newer. A trust that cannot be read leaves nothing held.
func (h *Holder) RefreshTrusting(ctx context.Context, fetch Fetch, trust TrustSource) error {
	h.refresh.Lock()
	defer h.refresh.Unlock()
	var (
		st     nodeevidence.NodeBuilderGrantStatement
		reason = ReasonUnreadable
	)
	tr, err := trust(ctx)
	if err == nil {
		st, reason, err = read(ctx, fetch, tr)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.grant, h.reason = nil, reason
	if reason == "" {
		h.grant = &st
	}
	return err
}

// RunTrusting is Run with the trust read again before every refresh.
func (h *Holder) RunTrusting(ctx context.Context, fetch Fetch, trust TrustSource, interval time.Duration, onErr func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := h.RefreshTrusting(ctx, fetch, trust); err != nil && onErr != nil {
			onErr(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
