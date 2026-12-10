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

package boundaryjudge

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

const (
	grantIssuer  = "https://platform.example/fulcio/oidc"
	platformSAN  = "judge-internal@testifysec.com"
	grantNodeID  = "spiffe://platform.example/tenant/" + testTenant + "/node/3f2e1d0c-9b8a-4766-8554-433221100fed"
	grantUserID  = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	grantIDValue = "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9"
)

var (
	grantRegistration = "gitoid:blob:sha256:" + strings.Repeat("ab", 32)
	grantPlatform     = Signer{SAN: platformSAN, Issuer: grantIssuer}
	grantNode         = GrantNode{RegistrationGitoid: grantRegistration, TenantID: testTenant, NodeID: grantNodeID}
)

// grantPKI is a platform root and a way to mint leaves under it.
type grantPKI struct {
	root *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newGrantPKI(t *testing.T) grantPKI {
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
	return grantPKI{root: root, key: key}
}

// sign signs payload with a fresh leaf under the root naming email and uri, issued by issuer, timestamped at now.
func (p grantPKI) sign(t *testing.T, payload []byte, email, uri, issuer string) dsse.Envelope {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	exts, err := certificate.Extensions{Issuer: issuer}.Render()
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), ExtraExtensions: exts,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	if email != "" {
		tpl.EmailAddresses = []string{email}
	}
	if uri != "" {
		u, perr := url.Parse(uri)
		require.NoError(t, perr)
		tpl.URIs = []*url.URL{u}
	}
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

// signUnstamped is sign with no timestamp.
func (p grantPKI) signUnstamped(t *testing.T, payload []byte, email, issuer string) dsse.Envelope {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	exts, err := certificate.Extensions{Issuer: issuer}.Render()
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "leaf"}, EmailAddresses: []string{email},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), ExtraExtensions: exts,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.root, &key.PublicKey, p.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	s, err := cryptoutil.NewX509Signer(cryptoutil.NewECDSASigner(key, crypto.SHA256), leaf, nil, []*x509.Certificate{p.root})
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(s))
	require.NoError(t, err)
	return env
}

func grantPredicate() nodeevidence.NodeBuilderGrant {
	return nodeevidence.NodeBuilderGrant{
		GrantID: grantIDValue, TenantID: testTenant, NodeID: grantNodeID, Pool: "prod-gitlab", CIKind: "gitlab",
		CIInstanceURL: "https://gitlab.courts-demo.internal", RunnerIDs: []string{"2"}, RunnerConfigSHA256: strings.Repeat("c", 64),
		RefAllowlist: []string{"refs/heads/main"}, GrantedAt: now.Add(-time.Hour), GrantedBy: grantUserID, GrantedAAL: "aal2",
		GrantedAttestation: nodeevidence.GrantAttestationAdminOwnedRunner,
	}
}

func grantPayload(t *testing.T, registration string, p nodeevidence.NodeBuilderGrant) []byte {
	t.Helper()
	raw, err := nodeevidence.NewNodeBuilderGrantStatement(registration, p)
	require.NoError(t, err)
	return raw
}

func revocationPayload(t *testing.T) []byte {
	t.Helper()
	p := grantPredicate()
	at := now
	p.RevokedAt, p.RevokedReason = &at, "runner host retired"
	return grantPayload(t, grantRegistration, p)
}

var grantTSA = []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: now}}

// countersigned is env with the signatures of more appended: one envelope, one PAE, every signature over it. It is
// what the platform's Countersign stores (cilockd-builder-grant-p2.md §7.2).
func countersigned(env dsse.Envelope, more ...dsse.Envelope) dsse.Envelope {
	out := env
	out.Signatures = append([]dsse.Signature(nil), env.Signatures...)
	for _, m := range more {
		out.Signatures = append(out.Signatures, m.Signatures...)
	}
	return out
}

// countersignedGrant is a grant signed by a person and countersigned by the platform signer, both timestamped.
func (p grantPKI) countersignedGrant(t *testing.T, payload []byte) dsse.Envelope {
	t.Helper()
	return countersigned(p.sign(t, payload, "admin@courts.example", "", grantIssuer), p.sign(t, payload, platformSAN, "", grantIssuer))
}

func TestVerifyBuilderGrant_APersonsGrantAboutThisNode(t *testing.T) {
	pki := newGrantPKI(t)
	env := pki.countersignedGrant(t, grantPayload(t, grantRegistration, grantPredicate()))
	st, err := VerifyBuilderGrant(env, []*x509.Certificate{pki.root}, grantPlatform, grantTSA, grantNode)
	require.NoError(t, err)
	require.Equal(t, grantIDValue, st.Predicate.GrantID)
	require.False(t, st.Revoked())

	rev := pki.sign(t, revocationPayload(t), platformSAN, "", grantIssuer)
	st, err = VerifyBuilderGrant(rev, []*x509.Certificate{pki.root}, grantPlatform, grantTSA, grantNode)
	require.ErrorIs(t, err, ErrGrantRevoked, "a verified revocation is not a grant")
	require.True(t, st.Revoked())
}

func TestVerifyBuilderGrant_Refuses(t *testing.T) {
	pki := newGrantPKI(t)
	other := newGrantPKI(t)
	grant := grantPayload(t, grantRegistration, grantPredicate())
	anchor := []*x509.Certificate{pki.root}
	otherNode := grantPredicate()
	otherNode.NodeID = "spiffe://platform.example/tenant/" + testTenant + "/node/11111111-2222-4333-8444-555555555555"

	cases := map[string]struct {
		env    dsse.Envelope
		anchor []*x509.Certificate
		tsv    []timestamp.TimestampVerifier
		node   GrantNode
	}{
		"another root":                  {env: other.countersignedGrant(t, grant), anchor: anchor, tsv: grantTSA, node: grantNode},
		"no timestamp authority":        {env: pki.countersignedGrant(t, grant), anchor: anchor, node: grantNode},
		"untrusted timestamp":           {env: pki.countersignedGrant(t, grant), anchor: anchor, tsv: []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: now.Add(24 * time.Hour)}}, node: grantNode},
		"grant by the platform":         {env: pki.sign(t, grant, platformSAN, "", grantIssuer), anchor: anchor, tsv: grantTSA, node: grantNode},
		"grant by a person only":        {env: pki.sign(t, grant, "admin@courts.example", "", grantIssuer), anchor: anchor, tsv: grantTSA, node: grantNode},
		"grant by two persons":          {env: countersigned(pki.sign(t, grant, "admin@courts.example", "", grantIssuer), pki.sign(t, grant, "owner@courts.example", "", grantIssuer)), anchor: anchor, tsv: grantTSA, node: grantNode},
		"grant by an agent":             {env: countersigned(pki.sign(t, grant, "", "spiffe://platform.example/tenant/"+testTenant+"/agent/b21a1e5b-550d-4118-9f70-7bfda03e185b", grantIssuer), pki.sign(t, grant, platformSAN, "", grantIssuer)), anchor: anchor, tsv: grantTSA, node: grantNode},
		"grant by another issuer":       {env: countersigned(pki.sign(t, grant, "admin@courts.example", "", "https://accounts.example"), pki.sign(t, grant, platformSAN, "", grantIssuer)), anchor: anchor, tsv: grantTSA, node: grantNode},
		"platform under another root":   {env: countersigned(pki.sign(t, grant, "admin@courts.example", "", grantIssuer), other.sign(t, grant, platformSAN, "", grantIssuer)), anchor: anchor, tsv: grantTSA, node: grantNode},
		"platform over another payload": {env: countersigned(pki.sign(t, grant, "admin@courts.example", "", grantIssuer), pki.sign(t, grantPayload(t, grantRegistration, otherNode), platformSAN, "", grantIssuer)), anchor: anchor, tsv: grantTSA, node: grantNode},
		"revocation by a person":        {env: pki.sign(t, revocationPayload(t), "admin@courts.example", "", grantIssuer), anchor: anchor, tsv: grantTSA, node: grantNode},
		"another registration":          {env: pki.countersignedGrant(t, grant), anchor: anchor, tsv: grantTSA, node: GrantNode{RegistrationGitoid: "gitoid:blob:sha256:" + strings.Repeat("cd", 32), TenantID: testTenant, NodeID: grantNodeID}},
		"another node":                  {env: pki.countersignedGrant(t, grantPayload(t, grantRegistration, otherNode)), anchor: anchor, tsv: grantTSA, node: grantNode},
		"no anchor":                     {env: pki.countersignedGrant(t, grant), tsv: grantTSA, node: grantNode},
		"not a grant statement":         {env: pki.countersignedGrant(t, []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)), anchor: anchor, tsv: grantTSA, node: grantNode},
	}
	for name, c := range cases {
		_, err := VerifyBuilderGrant(c.env, c.anchor, grantPlatform, c.tsv, c.node)
		require.Error(t, err, name)
		require.False(t, errors.Is(err, ErrGrantRevoked), name)
	}
}

// Each of the two signatures a grant needs must itself be timestamped: an untimestamped person signature beside a
// timestamped platform one, or the other way round, is refused (cilockd-builder-grant-p2.md §7.2).
func TestVerifyBuilderGrant_BothSignaturesAreTimestamped(t *testing.T) {
	pki := newGrantPKI(t)
	grant := grantPayload(t, grantRegistration, grantPredicate())
	anchor := []*x509.Certificate{pki.root}
	cases := map[string]dsse.Envelope{
		"person unstamped":   countersigned(pki.sign(t, grant, platformSAN, "", grantIssuer), pki.signUnstamped(t, grant, "admin@courts.example", grantIssuer)),
		"platform unstamped": countersigned(pki.sign(t, grant, "admin@courts.example", "", grantIssuer), pki.signUnstamped(t, grant, platformSAN, grantIssuer)),
	}
	for name, env := range cases {
		_, err := VerifyBuilderGrant(env, anchor, grantPlatform, grantTSA, grantNode)
		require.Error(t, err, name)
	}
}
