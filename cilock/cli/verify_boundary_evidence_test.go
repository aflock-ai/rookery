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

package cli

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
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/gitoid"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

const vectorTenant = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"

var vectorCollectionTime = time.Date(2026, 10, 20, 11, 30, 0, 0, time.UTC)

// mintBoundaryCert issues a cert valid around the vectors' collection time.
func mintBoundaryCert(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, shape func(*x509.Certificate)) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "boundary-test"},
		NotBefore: vectorCollectionTime.Add(-5 * time.Minute), NotAfter: vectorCollectionTime.Add(5 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
	}
	shape(tpl)
	signer, signerKey := parent, parentKey
	if parent == nil {
		signer, signerKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, cert
}

func mintBoundaryCA(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	return mintBoundaryCert(t, nil, nil, func(c *x509.Certificate) {
		c.IsCA, c.KeyUsage, c.ExtKeyUsage = true, x509.KeyUsageCertSign, nil
		c.NotBefore, c.NotAfter = vectorCollectionTime.Add(-24*time.Hour), vectorCollectionTime.Add(24*time.Hour)
	})
}

func agentLeafShape(tenant string) func(*x509.Certificate) {
	return func(c *x509.Certificate) {
		u, _ := url.Parse("spiffe://platform.testifysec.com/tenant/" + tenant + "/agent/b21a1e5b-550d-4118-9f70-7bfda03e185b")
		c.URIs = []*url.URL{u}
	}
}

func TestLoadBoundaryEvidenceNeedsBothFiles(t *testing.T) {
	ev, err := loadBoundaryEvidence(context.Background(), options.VerifyOptions{}, nil, nil)
	require.NoError(t, err)
	require.Nil(t, ev)
	for _, vo := range []options.VerifyOptions{{BoundaryReceiptPath: "r.json"}, {NodeRegistrationPath: "g.json"}} {
		_, err := loadBoundaryEvidence(context.Background(), vo, nil, nil)
		require.ErrorContains(t, err, "together")
	}
}

// registrationFacts credits only the platform signer the bundle names: an
// agent leaf chains to the same anchor and must not register its own node,
// and a bundle that names no signer credits nobody.
func TestRegistrationFactsRequiresThePlatformSigner(t *testing.T) {
	caKey, ca := mintBoundaryCA(t)
	ts := timestamp.FakeTimestamper{T: vectorCollectionTime}
	sign := func(shape func(*x509.Certificate), predicateType string) dsse.Envelope {
		key, cert := mintBoundaryCert(t, ca, caKey, shape)
		pred, err := json.Marshal(nodeevidence.NodeRegistration{Node: nodeevidence.RegisteredNode{TenantID: vectorTenant}})
		require.NoError(t, err)
		st, err := intoto.NewStatement(predicateType, pred, map[string]cryptoutil.DigestSet{
			nodeevidence.SubjectNodeKey: {cryptoutil.DigestValue{Hash: crypto.SHA256}: strings.Repeat("d", 64)},
		})
		require.NoError(t, err)
		payload, err := json.Marshal(st)
		require.NoError(t, err)
		x, err := cryptoutil.NewX509Signer(cryptoutil.NewECDSASigner(key, crypto.SHA256), cert, nil, []*x509.Certificate{ca})
		require.NoError(t, err)
		env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(x), dsse.SignWithTimestampers(ts))
		require.NoError(t, err)
		return env
	}
	want := platformconfig.PlatformSigner{SAN: "platform-signer@platform.example", Issuer: "https://platform.example/fulcio/oidc"}
	issued := func(san, issuer string) func(*x509.Certificate) {
		return func(c *x509.Certificate) {
			c.EmailAddresses = []string{san}
			exts, err := certificate.Extensions{Issuer: issuer}.Render()
			require.NoError(t, err)
			c.ExtraExtensions = exts
		}
	}
	platform := issued(want.SAN, want.Issuer)
	tsv := []timestamp.TimestampVerifier{ts}
	anchor := []*x509.Certificate{ca}

	f := registrationFacts(sign(platform, nodeevidence.RegistrationPredicateType), anchor, want, tsv)
	require.True(t, f.SignerChainsToAnchor)
	require.Equal(t, vectorCollectionTime, f.TimestampedAt)
	require.Equal(t, vectorTenant, f.Predicate.Node.TenantID)
	require.Equal(t, strings.Repeat("d", 64), f.Subjects[nodeevidence.SubjectNodeKey])
	require.Equal(t, nodeevidence.RevocationUnknown, f.Revocation, "revocation is not knowable offline")

	for name, f := range map[string]nodeevidence.RegistrationFacts{
		"agent signer under the same anchor": registrationFacts(sign(agentLeafShape(vectorTenant), nodeevidence.RegistrationPredicateType), anchor, want, tsv),
		"bundle names no platform signer":    registrationFacts(sign(platform, nodeevidence.RegistrationPredicateType), anchor, platformconfig.PlatformSigner{}, tsv),
		"right SAN, another issuer":          registrationFacts(sign(issued(want.SAN, "https://other.example"), nodeevidence.RegistrationPredicateType), anchor, want, tsv),
		"another SAN, right issuer":          registrationFacts(sign(issued("x@platform.example", want.Issuer), nodeevidence.RegistrationPredicateType), anchor, want, tsv),
		"no anchor":                          registrationFacts(sign(platform, nodeevidence.RegistrationPredicateType), nil, want, tsv),
		"another predicate type":             registrationFacts(sign(platform, nodeevidence.BoundaryPredicateType), anchor, want, tsv),
		// v3 made ak and ek conditional: a v2 statement is refused by its
		// exact type, never read as v3.
		"a v2 registration": registrationFacts(sign(platform, "https://pushgate.dev/attestations/node-registration/v2"), anchor, want, tsv),
	} {
		require.False(t, f.SignerChainsToAnchor && f.Predicate.Node.TenantID != "", name)
		require.Empty(t, f.Subjects, name)
	}

	// From files: each is named by the gitoid of the bytes it was decoded
	// from, and the receipt's time is its own TSA token's.
	dir := t.TempDir()
	write := func(name string, env dsse.Envelope) (string, string) {
		raw, err := json.Marshal(env)
		require.NoError(t, err)
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, raw, 0o600))
		gid, err := gitoid.New(bytes.NewReader(raw), gitoid.WithSha256(), gitoid.WithContentLength(int64(len(raw))))
		require.NoError(t, err)
		return p, gid.URI()
	}
	rp, rgid := write("receipt.json", sign(platform, nodeevidence.BoundaryPredicateType))
	gp, ggid := write("registration.json", sign(platform, nodeevidence.RegistrationPredicateType))
	ev, err := loadBoundaryEvidence(context.Background(), options.VerifyOptions{BoundaryReceiptPath: rp, NodeRegistrationPath: gp, PlatformSigner: want}, anchor, tsv)
	require.NoError(t, err)
	require.Equal(t, rgid, ev.receiptGitoid)
	require.Equal(t, "gitoid:blob:sha256:"+ev.receipt.Gitoid, rgid, "B7e reads the bare hex of the bytes read")
	require.Len(t, ev.receipt.Gitoid, 64)
	require.Equal(t, ggid, ev.regGitoid)
	require.Equal(t, vectorCollectionTime, ev.receipt.TimestampedAt)
	require.True(t, ev.registration.SignerChainsToAnchor)
	_, err = loadBoundaryEvidence(context.Background(), options.VerifyOptions{BoundaryReceiptPath: filepath.Join(dir, "absent.json"), NodeRegistrationPath: gp}, anchor, tsv)
	require.ErrorContains(t, err, "--boundary-receipt")
}
