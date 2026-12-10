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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

const (
	issuer     = "https://platform.example/fulcio/oidc"
	platform   = "judge-internal@testifysec.com"
	tenant     = "0b3d1e27-0000-4000-8000-000000000001"
	reg        = "5e9a0c11-0000-4000-8000-000000000003"
	nodeID     = "spiffe://platform.example/tenant/" + tenant + "/node/7d1c5a52-0000-4000-8000-000000000002"
	grantorID  = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	grantIDVal = "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9"
)

var (
	now          = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	registration = "gitoid:blob:sha256:" + strings.Repeat("ab", 32)
	node         = boundaryjudge.GrantNode{RegistrationGitoid: registration, TenantID: tenant, NodeID: nodeID}
)

// pki is a platform root and the leaves it issues.
type pki struct {
	root *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newPKI(t *testing.T) pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "platform root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return pki{root: root, key: key}
}

func (p pki) sign(t *testing.T, payload []byte, email string) dsse.Envelope {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	exts, err := certificate.Extensions{Issuer: issuer}.Render()
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, EmailAddresses: []string{email},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), ExtraExtensions: exts,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.root, &key.PublicKey, p.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	s, err := cryptoutil.NewX509Signer(cryptoutil.NewECDSASigner(key, crypto.SHA256), leaf, nil, []*x509.Certificate{p.root})
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(s),
		dsse.SignWithTimestampers(timestamp.FakeTimestamper{T: now}))
	require.NoError(t, err)
	return env
}

func predicate() nodeevidence.NodeBuilderGrant {
	return nodeevidence.NodeBuilderGrant{
		GrantID: grantIDVal, TenantID: tenant, NodeID: nodeID, Pool: "prod-gitlab", CIKind: "gitlab",
		CIInstanceURL: "https://gitlab.courts-demo.internal", RunnerIDs: []string{"2"}, RunnerConfigSHA256: strings.Repeat("c", 64),
		RefAllowlist: []string{"refs/heads/main"}, GrantedAt: now.Add(-time.Hour), GrantedBy: grantorID, GrantedAAL: "aal2",
		GrantedAttestation: nodeevidence.GrantAttestationAdminOwnedRunner,
	}
}

func statement(t *testing.T, p nodeevidence.NodeBuilderGrant) []byte {
	t.Helper()
	raw, err := nodeevidence.NewNodeBuilderGrantStatement(registration, p)
	require.NoError(t, err)
	return raw
}

// grant is a person's grant countersigned by the platform (§7.2), as JSON.
func (p pki) grant(t *testing.T, pred nodeevidence.NodeBuilderGrant) []byte {
	t.Helper()
	raw := statement(t, pred)
	env := p.sign(t, raw, "admin@courts.example")
	env.Signatures = append(env.Signatures, p.sign(t, raw, platform).Signatures...)
	out, err := json.Marshal(env)
	require.NoError(t, err)
	return out
}

func (p pki) revocation(t *testing.T) []byte {
	t.Helper()
	pred := predicate()
	at := now
	pred.RevokedAt, pred.RevokedReason = &at, "runner host retired"
	out, err := json.Marshal(p.sign(t, statement(t, pred), platform))
	require.NoError(t, err)
	return out
}

func (p pki) trust() Trust {
	return Trust{Anchor: []*x509.Certificate{p.root}, Signer: boundaryjudge.Signer{SAN: platform, Issuer: issuer},
		TSA: []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: now}}, Node: node}
}

func answer(raw []byte, found bool, err error) Fetch {
	return func(context.Context) ([]byte, bool, error) { return raw, found, err }
}

func TestHolder_HoldsOnlyAVerifiedGrant(t *testing.T) {
	p := newPKI(t)
	var h Holder
	_, ok, why := h.Current()
	require.False(t, ok)
	require.Equal(t, ReasonUnreadable, why, "before the first read the node holds nothing")

	require.NoError(t, h.Refresh(context.Background(), answer(p.grant(t, predicate()), true, nil), p.trust()))
	st, ok, why := h.Current()
	require.True(t, ok)
	require.Empty(t, why)
	require.Equal(t, grantIDVal, st.Predicate.GrantID)
}

func TestHolder_AnythingElseIsNoGrantAndClearsTheLastOne(t *testing.T) {
	p := newPKI(t)
	other := newPKI(t)
	otherNode := predicate()
	otherNode.NodeID = "spiffe://platform.example/tenant/" + tenant + "/node/11111111-2222-4333-8444-555555555555"

	cases := map[string]struct {
		fetch Fetch
		why   string
	}{
		"absent (404)":          {answer(nil, false, nil), ReasonNone},
		"a verified revocation": {answer(p.revocation(t), true, nil), ReasonNone},
		"a read failure":        {answer(nil, false, errors.New("HTTP 503")), ReasonUnreadable},
		"not an envelope":       {answer([]byte("<html>"), true, nil), ReasonUnreadable},
		"another root":          {answer(other.grant(t, predicate()), true, nil), ReasonUnreadable},
		"another node's grant":  {answer(p.grant(t, otherNode), true, nil), ReasonUnreadable},
	}
	for name, c := range cases {
		var h Holder
		require.NoError(t, h.Refresh(context.Background(), answer(p.grant(t, predicate()), true, nil), p.trust()), name)
		_ = h.Refresh(context.Background(), c.fetch, p.trust())
		_, ok, why := h.Current()
		require.False(t, ok, name)
		require.Equal(t, c.why, why, name)
	}
}

func TestHolder_RunReadsAtOnceAndAgainEachInterval(t *testing.T) {
	p := newPKI(t)
	g := p.grant(t, predicate())
	reads := make(chan struct{}, 8)
	fetch := func(context.Context) ([]byte, bool, error) {
		select {
		case reads <- struct{}{}:
		default:
		}
		return g, true, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	var h Holder
	done := make(chan struct{})
	go func() { h.Run(ctx, fetch, p.trust(), time.Millisecond, nil); close(done) }()
	<-reads
	<-reads
	cancel()
	<-done
	_, ok, _ := h.Current()
	require.True(t, ok)
}
