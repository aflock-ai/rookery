// jade:ring local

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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/stretchr/testify/require"
)

// The trust and the node identity a real node judges its grant under (docs/design/planned/
// cilockd-runner-sock-node-serve.md §2): the anchor, the TSA and the platform signer from discovery, and node_id from
// the node's own platform-signed registration.

func pemOf(t *testing.T, p pki) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.root.Raw}))
}

func discovery(bundle string, signer *config.PlatformSigner) *config.Discovery {
	return &config.Discovery{Signing: &config.SigningDiscovery{TrustBundlePEM: bundle, PlatformSigner: signer}}
}

// rolloverOf is a CA certificate for a new key under p's root name, signed by p's key: issuer equals subject, but it
// is not self-signed.
func rolloverOf(t *testing.T, p pki) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: p.root.Subject, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.root, &key.PublicKey, p.key)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, c.RawIssuer, c.RawSubject, "the rollover's names match")
	return c
}

func TestTrustFromDiscovery_ARolloverCertificateIsNoAnchor(t *testing.T) {
	p, tsa := newPKI(t), newPKI(t)
	roll := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rolloverOf(t, p).Raw}))
	signer := &config.PlatformSigner{SAN: platform, Issuer: issuer}

	_, err := TrustFromDiscovery(discovery(roll, signer), []byte(pemOf(t, tsa)))
	require.ErrorContains(t, err, "holds no root", "a bundle holding only a rollover certificate has no anchor")

	tr, err := TrustFromDiscovery(discovery(pemOf(t, p)+roll, signer), []byte(pemOf(t, tsa)))
	require.NoError(t, err)
	require.Len(t, tr.Anchor, 1)
	require.True(t, tr.Anchor[0].Equal(p.root), "only the self-signed root anchors")
}

func TestTrustFromDiscovery_TakesTheBundleTheTSAAndThePublishedSigner(t *testing.T) {
	p, tsa := newPKI(t), newPKI(t)
	signer := &config.PlatformSigner{SAN: platform, Issuer: issuer}
	tr, err := TrustFromDiscovery(discovery(pemOf(t, p), signer), []byte(pemOf(t, tsa)))
	require.NoError(t, err)
	require.Len(t, tr.Anchor, 1)
	require.True(t, tr.Anchor[0].Equal(p.root))
	require.Equal(t, boundaryjudge.Signer{SAN: platform, Issuer: issuer}, tr.Signer)
	require.Len(t, tr.TSA, 1)
	require.Equal(t, boundaryjudge.GrantNode{}, tr.Node, "the node's identity comes from its registration, never discovery")

	for name, c := range map[string]struct {
		d   *config.Discovery
		tsa []byte
	}{
		"no signing section":        {&config.Discovery{}, []byte(pemOf(t, tsa))},
		"no trust bundle":           {discovery("", signer), []byte(pemOf(t, tsa))},
		"a bundle that is not PEM":  {discovery("not pem", signer), []byte(pemOf(t, tsa))},
		"no platform signer":        {discovery(pemOf(t, p), nil), []byte(pemOf(t, tsa))},
		"a signer with no SAN":      {discovery(pemOf(t, p), &config.PlatformSigner{Issuer: issuer}), []byte(pemOf(t, tsa))},
		"a signer with no issuer":   {discovery(pemOf(t, p), &config.PlatformSigner{SAN: platform}), []byte(pemOf(t, tsa))},
		"no timestamp chain":        {discovery(pemOf(t, p), signer), nil},
		"a timestamp chain not PEM": {discovery(pemOf(t, p), signer), []byte("nothing")},
	} {
		_, err := TrustFromDiscovery(c.d, c.tsa)
		require.Error(t, err, name)
	}
}

// registrationOf is the platform's node-registration statement for the node, signed by email, as stored bytes.
func (p pki) registrationOf(t *testing.T, email, tenantID, spiffeID, predicateType string) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"name": "node-key", "digest": map[string]string{"sha256": strings.Repeat("d", 64)}}},
		"predicateType": predicateType,
		"predicate": map[string]any{"node": map[string]string{
			"id": "7d1c5a52-0000-4000-8000-000000000002", "tenant_id": tenantID, "spiffe_id": spiffeID}},
	})
	require.NoError(t, err)
	raw, err := json.Marshal(p.sign(t, payload, email))
	require.NoError(t, err)
	return raw
}

func gitoidOf(t *testing.T, raw []byte) string {
	t.Helper()
	_, gid, err := boundaryjudge.DecodeWithGitoid(raw)
	require.NoError(t, err)
	return gid
}

func TestNodeFromRegistration_IsTheVerifiedRegistrationsNode(t *testing.T) {
	p := newPKI(t)
	tr := p.trust()
	tr.Node = boundaryjudge.GrantNode{}
	good := p.registrationOf(t, platform, tenant, nodeID, nodeevidence.RegistrationPredicateType)
	n, err := NodeFromRegistration(good, gitoidOf(t, good), tenant, tr)
	require.NoError(t, err)
	require.Equal(t, boundaryjudge.GrantNode{RegistrationGitoid: gitoidOf(t, good), TenantID: tenant, NodeID: nodeID}, n)

	otherTenant := "0b3d1e27-0000-4000-8000-000000000009"
	foreignID := strings.Replace(nodeID, tenant, otherTenant, 1)
	for name, raw := range map[string][]byte{
		"signed by a person, not the platform": p.registrationOf(t, "admin@courts.example", tenant, nodeID, nodeevidence.RegistrationPredicateType),
		"under another root":                   newPKI(t).registrationOf(t, platform, tenant, nodeID, nodeevidence.RegistrationPredicateType),
		"another tenant's registration":        p.registrationOf(t, platform, otherTenant, foreignID, nodeevidence.RegistrationPredicateType),
		"a node id of another tenant":          p.registrationOf(t, platform, tenant, foreignID, nodeevidence.RegistrationPredicateType),
		"not a node id":                        p.registrationOf(t, platform, tenant, "spiffe://platform.example/agent/x", nodeevidence.RegistrationPredicateType),
		"not a registration":                   p.registrationOf(t, platform, tenant, nodeID, nodeevidence.NodeBuilderGrantPredicateType),
		"not an envelope":                      []byte("{"),
	} {
		gid := ""
		if _, g, err := boundaryjudge.DecodeWithGitoid(raw); err == nil {
			gid = g
		}
		_, err := NodeFromRegistration(raw, gid, tenant, tr)
		require.Error(t, err, name)
	}

	_, err = NodeFromRegistration(good, registration, tenant, tr)
	require.Error(t, err, "bytes whose gitoid is not node.json's registration are another statement")
}

// Trust is read on every refresh, inside it: a rotated bundle or a registration that stops verifying reaches the very
// next read, and a trust that cannot be read leaves nothing held (P2 FAIL_OPEN).
func TestHolder_ReadsTheTrustOnEveryRefresh(t *testing.T) {
	p, rotated := newPKI(t), newPKI(t)
	reads := 0
	current, fail := p.trust(), error(nil)
	src := func(context.Context) (Trust, error) { reads++; return current, fail }
	fetch := answer(p.grant(t, predicate()), true, nil)

	var h Holder
	require.NoError(t, h.RefreshTrusting(context.Background(), fetch, src))
	_, ok, why := h.Current()
	require.True(t, ok, why)

	fail = errors.New("discovery could not be read")
	require.Error(t, h.RefreshTrusting(context.Background(), fetch, src))
	_, ok, why = h.Current()
	require.False(t, ok, "no trust, no grant")
	require.Equal(t, ReasonUnreadable, why)

	current, fail = rotated.trust(), nil
	require.Error(t, h.RefreshTrusting(context.Background(), fetch, src))
	_, ok, _ = h.Current()
	require.False(t, ok, "a grant under the bundle the platform rotated away from is not held")
	require.Equal(t, 3, reads)
}
