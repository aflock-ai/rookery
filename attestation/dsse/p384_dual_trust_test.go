// jade:ring local

// Copyright 2026 The Aflock Authors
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

package dsse

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	rtimestamp "github.com/aflock-ai/rookery/attestation/timestamp"
	digitimestamp "github.com/digitorus/timestamp"
	"github.com/stretchr/testify/require"
)

// platformPKI is one generation of a platform hierarchy shaped like Judge's
// (judge-api/pkg/pki): a root that signs a Fulcio CA and a TSA leaf directly.
type platformPKI struct {
	root, fulcio, tsa          *x509.Certificate
	rootKey, fulcioKey, tsaKey *ecdsa.PrivateKey
	hash                       crypto.Hash
}

func ecCert(t *testing.T, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func newPlatformPKI(t *testing.T, curve elliptic.Curve, name string, hash crypto.Hash) platformPKI {
	t.Helper()
	gen := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		return k
	}
	p := platformPKI{rootKey: gen(), fulcioKey: gen(), tsaKey: gen(), hash: hash}
	p.root = ecCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: name + " Root CA"}, IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign}, nil, &p.rootKey.PublicKey, p.rootKey)
	p.fulcio = ecCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: name + " Fulcio CA"}, IsCA: true, BasicConstraintsValid: true,
		MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}},
		p.root, &p.fulcioKey.PublicKey, p.rootKey)
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	require.NoError(t, err)
	p.tsa = ecCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: name + " TSA"}, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}}},
		p.root, &p.tsaKey.PublicKey, p.rootKey)
	return p
}

// signTimestamped signs payload with a fresh leaf of leafCurve issued by p's
// Fulcio CA, through rookery's ordinary signer (SHA-256), and timestamps the
// signature with p's TSA under p.hash.
func (p platformPKI) signTimestamped(t *testing.T, leafCurve elliptic.Curve, payload []byte) Envelope {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(leafCurve, rand.Reader)
	require.NoError(t, err)
	leaf := ecCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "leaf"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, NotAfter: time.Now().Add(10 * time.Minute)},
		p.fulcio, &leafKey.PublicKey, p.fulcioKey)
	signer, err := cryptoutil.NewSigner(leafKey, cryptoutil.SignWithCertificate(leaf),
		cryptoutil.SignWithIntermediates([]*x509.Certificate{p.fulcio}))
	require.NoError(t, err)
	env, err := Sign("application/vnd.test", bytes.NewReader(payload), SignWithSigners(signer))
	require.NoError(t, err)

	h := p.hash.New()
	h.Write(env.Signatures[0].Signature)
	ts := digitimestamp.Timestamp{HashAlgorithm: p.hash, HashedMessage: h.Sum(nil), Time: time.Now(),
		Policy: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2}, Certificates: []*x509.Certificate{p.root}, AddTSACertificate: true}
	resp, err := ts.CreateResponseWithOpts(p.tsa, p.tsaKey, p.hash)
	require.NoError(t, err)
	parsed, err := digitimestamp.ParseResponse(resp)
	require.NoError(t, err)
	env.Signatures[0].Timestamps = []SignatureTimestamp{{Type: TimestampRFC3161, Data: parsed.RawToken}}
	return env
}

func (p platformPKI) tsaVerifier() rtimestamp.TSPVerifier {
	return rtimestamp.NewVerifier(rtimestamp.VerifyWithCerts([]*x509.Certificate{p.root}))
}

// TestDualTrust_P256AndP384Hierarchies is the verifier half of
// judge docs/design/planned/pqc-pki-v2.md (§3.4, slice S4): with both the v1
// (P-256) and v2 (P-384) platform roots and TSAs trusted, evidence from either
// generation verifies, including a P-256 leaf under the P-384 CA (the interim
// state before clients switch), and evidence from v2 does not verify with v1
// trust alone.
func TestDualTrust_P256AndP384Hierarchies(t *testing.T) {
	v1 := newPlatformPKI(t, elliptic.P256(), "v1", crypto.SHA256)
	v2 := newPlatformPKI(t, elliptic.P384(), "v2", crypto.SHA384)
	payload := []byte("payload")

	both := []VerificationOption{
		VerifyWithRoots(v1.root, v2.root),
		VerifyWithIntermediates(v1.fulcio, v2.fulcio),
		VerifyWithTimestampVerifiers(v1.tsaVerifier(), v2.tsaVerifier()),
	}
	cases := map[string]Envelope{
		"v1 chain, P-256 leaf": v1.signTimestamped(t, elliptic.P256(), payload),
		"v2 chain, P-384 leaf": v2.signTimestamped(t, elliptic.P384(), payload),
		"v2 chain, P-256 leaf": v2.signTimestamped(t, elliptic.P256(), payload),
	}
	for name, env := range cases {
		_, err := env.Verify(both...)
		require.NoError(t, err, "%s must verify under dual trust", name)
	}

	_, err := cases["v2 chain, P-384 leaf"].Verify(
		VerifyWithRoots(v1.root),
		VerifyWithIntermediates(v1.fulcio, v2.fulcio),
		VerifyWithTimestampVerifiers(v1.tsaVerifier()),
	)
	require.Error(t, err, "v2 evidence must not verify with v1 trust alone")

	// A v2 signature timestamped by v2 but checked with only the v1 TSA fails
	// on the timestamp even when the v2 root is trusted for the chain.
	_, err = cases["v2 chain, P-384 leaf"].Verify(
		VerifyWithRoots(v1.root, v2.root),
		VerifyWithIntermediates(v2.fulcio),
		VerifyWithTimestampVerifiers(v1.tsaVerifier()),
	)
	require.Error(t, err)
}
