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

package ocibundle

// The appliance's VSA (#13117, design §8b): signed by a ten-minute leaf from
// the appliance's ephemeral Fulcio, whose self-signed root rides in
// signatures[].intermediates, plus an RFC 3161 token. These tests run the
// verification Kyverno's SigstoreBundle keyless path runs (sigstore-go, with
// the Fulcio root and the TSA as trusted material, tlog and SCT not required)
// on a VSA whose leaf expired before the check.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	dtimestamp "github.com/digitorus/timestamp"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/stretchr/testify/require"
)

const (
	applianceSAN    = "judge-internal@testifysec.com"
	applianceIssuer = "https://appliance.example/fulcio/oidc"
)

var (
	oidFulcioIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidExtKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37}
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

func issue(t *testing.T, tpl *x509.Certificate, parent *ca, pub *ecdsa.PublicKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent.cert, pub, parent.key)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

// selfSignedCA is what ephemeralca creates: a self-signed CA root.
func selfSignedCA(t *testing.T, name string) *ca {
	t.Helper()
	key := newKey(t)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
	}
	return &ca{cert: issue(t, tpl, &ca{cert: tpl, key: key}, &key.PublicKey), key: key}
}

// fixedTimeTSA stamps every token at one time, so a test can place the
// signature inside a leaf's validity window that has since closed.
type fixedTimeTSA struct {
	ca   *ca
	leaf *x509.Certificate
	key  *ecdsa.PrivateKey
	at   time.Time
}

func newFixedTimeTSA(t *testing.T, at time.Time) *fixedTimeTSA {
	t.Helper()
	tsaRoot := selfSignedCA(t, "appliance tsa root")
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	require.NoError(t, err)
	key := newKey(t)
	leaf := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "appliance tsa"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: oidExtKeyUsage, Critical: true, Value: eku}},
	}, tsaRoot, &key.PublicKey)
	return &fixedTimeTSA{ca: tsaRoot, leaf: leaf, key: key, at: at}
}

func (a *fixedTimeTSA) Timestamp(_ context.Context, r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	resp, err := (&dtimestamp.Timestamp{
		HashAlgorithm: crypto.SHA256, HashedMessage: h[:], Time: a.at,
		Policy: asn1.ObjectIdentifier{1, 2, 3, 4, 1}, AddTSACertificate: true,
	}).CreateResponseWithOpts(a.leaf, a.key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	parsed, err := dtimestamp.ParseResponse(resp)
	if err != nil {
		return nil, err
	}
	return parsed.RawToken, nil
}

// applianceVSA signs a PASSED VSA the way createAndSignEnvelope does through
// the embedded Fulcio: a leaf valid for ten minutes from notBefore, the CA
// chain filed as intermediates, one RFC 3161 token.
func applianceVSA(t *testing.T, fulcio *ca, tsa *fixedTimeTSA, notBefore time.Time) dsse.Envelope {
	t.Helper()
	issuerExt, err := asn1.MarshalWithParams(applianceIssuer, "utf8")
	require.NoError(t, err)
	key := newKey(t)
	leaf := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: notBefore, NotAfter: notBefore.Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		EmailAddresses:  []string{applianceSAN},
		ExtraExtensions: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerExt}},
	}, fulcio, &key.PublicKey)
	base, err := cryptoutil.NewSigner(key)
	require.NoError(t, err)
	signer, err := cryptoutil.NewX509Signer(base, leaf, []*x509.Certificate{fulcio.cert}, nil)
	require.NoError(t, err)
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "image", "digest": map[string]string{"sha256": subjectHex}}},
		"predicateType": "https://slsa.dev/verification_summary/v1",
		"predicate":     map[string]any{"verificationResult": "PASSED"},
	})
	require.NoError(t, err)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(stmt),
		dsse.SignWithSigners(signer), dsse.SignWithTimestampers(tsa))
	require.NoError(t, err)
	require.Len(t, env.Signatures, 1)
	require.Len(t, env.Signatures[0].Intermediates, 1, "the appliance shape: the root rides as an intermediate")
	require.Len(t, env.Signatures[0].Timestamps, 1)
	return env
}

type keylessMaterial struct {
	root.BaseTrustedMaterial
	fulcio *x509.Certificate
	tsa    *fixedTimeTSA
}

func (m *keylessMaterial) FulcioCertificateAuthorities() []root.CertificateAuthority {
	return []root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: m.fulcio, ValidityPeriodStart: m.fulcio.NotBefore}}
}

func (m *keylessMaterial) TimestampingAuthorities() []root.TimestampingAuthority {
	return []root.TimestampingAuthority{&root.SigstoreTimestampingAuthority{
		Root: m.tsa.ca.cert, Leaf: m.tsa.leaf, ValidityPeriodStart: m.tsa.ca.cert.NotBefore,
	}}
}

// kyvernoKeyless is the check a Kyverno SigstoreBundle keyless entry makes
// with the appliance's roots, its subject and issuer, ignoreTlog and
// ignoreSCT: sigstore-go, one signed timestamp required.
func kyvernoKeyless(t *testing.T, raw []byte, fulcioRoot *x509.Certificate, tsa *fixedTimeTSA) error {
	t.Helper()
	var b bundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		return err
	}
	v, err := verify.NewVerifier(&keylessMaterial{fulcio: fulcioRoot, tsa: tsa}, verify.WithSignedTimestamps(1))
	require.NoError(t, err)
	id, err := verify.NewShortCertificateIdentity(applianceIssuer, "", applianceSAN, "")
	require.NoError(t, err)
	digest, err := hex.DecodeString(subjectHex)
	require.NoError(t, err)
	_, err = v.Verify(&b, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithCertificateIdentity(id)))
	return err
}

func TestApplianceVSAConvertsAndVerifiesAfterItsLeafExpired(t *testing.T) {
	signedAt := time.Now().Add(-30 * time.Minute)
	fulcio := selfSignedCA(t, "appliance fulcio root")
	tsa := newFixedTimeTSA(t, signedAt.Add(time.Minute))
	env := applianceVSA(t, fulcio, tsa, signedAt)

	raw, err := FromEnvelope(env)
	require.NoError(t, err, "the appliance VSA's self-signed root is not a real intermediate")
	require.NoError(t, kyvernoKeyless(t, raw, fulcio.cert, tsa), "a leaf twenty minutes expired verifies on its timestamp")

	back, err := ToEnvelope(raw)
	require.NoError(t, err)
	require.Equal(t, env.Payload, back.Payload)
	require.Equal(t, env.PayloadType, back.PayloadType)
	require.Equal(t, env.Signatures[0].Signature, back.Signatures[0].Signature)
	require.Equal(t, env.Signatures[0].KeyID, back.Signatures[0].KeyID)
	require.Equal(t, env.Signatures[0].Certificate, back.Signatures[0].Certificate, "the leaf comes back byte for byte")
	require.Equal(t, env.Signatures[0].Timestamps, back.Signatures[0].Timestamps, "the token comes back byte for byte")
	require.Empty(t, back.Signatures[0].Intermediates, "the root is left to the verifier's trust bundle")

	// Controls. Another appliance's Fulcio root does not admit it.
	require.Error(t, kyvernoKeyless(t, raw, selfSignedCA(t, "other appliance fulcio root").cert, tsa))

	// Without the timestamp nothing places the signature inside the leaf's
	// ten minutes: denied.
	untimed := env
	untimed.Signatures = []dsse.Signature{env.Signatures[0]}
	untimed.Signatures[0].Timestamps = nil
	rawUntimed, err := FromEnvelope(untimed)
	require.NoError(t, err)
	require.Error(t, kyvernoKeyless(t, rawUntimed, fulcio.cert, tsa))

	// A token from the same trusted TSA, stamped after the leaf expired,
	// does not save it.
	tsa.at = signedAt.Add(11 * time.Minute)
	late := applianceVSA(t, fulcio, tsa, signedAt)
	rawLate, err := FromEnvelope(late)
	require.NoError(t, err)
	require.Error(t, kyvernoKeyless(t, rawLate, fulcio.cert, tsa))
}

func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: dsse.PemTypeCertificate, Bytes: c.Raw})
}

// Only a certificate that can never be a trust anchor is omitted. Anything a
// verifier might need to build the chain is still refused, not dropped.
func TestFromEnvelopeStillRefusesAnIntermediateAVerifierMightNeed(t *testing.T) {
	signedAt := time.Now().Add(-time.Minute)
	fulcio := selfSignedCA(t, "appliance fulcio root")
	env := applianceVSA(t, fulcio, newFixedTimeTSA(t, signedAt), signedAt)

	withIntermediates := func(certs ...[]byte) dsse.Envelope {
		e := env
		e.Signatures = []dsse.Signature{env.Signatures[0]}
		e.Signatures[0].Intermediates = certs
		return e
	}

	interKey := newKey(t)
	realIntermediate := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "real intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}, fulcio, &interKey.PublicKey)

	// Issuer equals subject, but another key signed it: not self-signed.
	impostorKey := newKey(t)
	impostor := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: "appliance fulcio root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}, fulcio, &impostorKey.PublicKey)
	require.Equal(t, impostor.RawIssuer, impostor.RawSubject)

	leafKey := newKey(t)
	selfSignedLeafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "self-signed leaf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	selfSignedLeaf := issue(t, selfSignedLeafTpl, &ca{cert: selfSignedLeafTpl, key: leafKey}, &leafKey.PublicKey)

	refused := func(name string, e dsse.Envelope, want string) {
		t.Run(name, func(t *testing.T) {
			_, err := FromEnvelope(e)
			require.ErrorContains(t, err, want)
		})
	}
	refused("an intermediate issued by the root", withIntermediates(pemCert(realIntermediate)), "real intermediate")
	refused("the root plus a real intermediate", withIntermediates(pemCert(fulcio.cert), pemCert(realIntermediate)), "real intermediate")
	refused("issuer equals subject, signed by another key", withIntermediates(pemCert(impostor)), "appliance fulcio root")
	refused("a self-signed certificate that is not a CA", withIntermediates(pemCert(selfSignedLeaf)), "self-signed leaf")
	refused("not PEM", withIntermediates([]byte("x")), "not exactly one PEM certificate")
	refused("two certificates in one entry", withIntermediates(append(pemCert(fulcio.cert), pemCert(fulcio.cert)...)), "not exactly one PEM certificate")
}
