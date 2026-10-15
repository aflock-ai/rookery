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
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	dtimestamp "github.com/digitorus/timestamp"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/require"
)

// testTSA issues real RFC 3161 tokens. Its leaf marks the timeStamping EKU
// critical, as RFC 3161 §2.3 requires and sigstore-go enforces.
type testTSA struct {
	root, leaf *x509.Certificate
	key        *ecdsa.PrivateKey
}

func newTestTSA(t *testing.T) *testTSA {
	t.Helper()
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test tsa root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test tsa"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	return &testTSA{root: root, leaf: leaf, key: leafKey}
}

// Timestamp implements timestamp.Timestamper the way TSPTimestamper does:
// it returns the bare token, which is what cilock stores in the envelope.
func (a *testTSA) Timestamp(_ context.Context, r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	ts := dtimestamp.Timestamp{
		HashAlgorithm: crypto.SHA256, HashedMessage: h[:], Time: time.Now(),
		Policy: asn1.ObjectIdentifier{1, 2, 3, 4, 1}, AddTSACertificate: true,
	}
	resp, err := ts.CreateResponseWithOpts(a.leaf, a.key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	parsed, err := dtimestamp.ParseResponse(resp)
	if err != nil {
		return nil, err
	}
	return parsed.RawToken, nil
}

const subjectHex = "2144aecbbe862f17a48f248b150c2f1daa2e8dc8b5ca4a68451a1c6874d365d6"

// signedVSA is a key-signed, TSA-timestamped envelope over an in-toto
// statement about subjectHex: the shape the POC attaches.
func signedVSA(t *testing.T, tsa *testTSA) (dsse.Envelope, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := cryptoutil.NewSigner(key)
	require.NoError(t, err)
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"subject":       []any{map[string]any{"name": "image", "digest": map[string]string{"sha256": subjectHex}}},
		"predicateType": "https://slsa.dev/verification_summary/v1",
		"predicate":     map[string]any{"verificationResult": "PASSED"},
	})
	require.NoError(t, err)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(stmt),
		dsse.SignWithSigners(signer), dsse.SignWithTimestampers(tsa))
	require.NoError(t, err)
	require.Len(t, env.Signatures, 1)
	require.Len(t, env.Signatures[0].Timestamps, 1)
	return env, key
}

// verifiedTimes runs cilock's envelope verification with the TSA trusted and
// returns the TSA times it accepted: what a policy timestampConstraint reads.
func verifiedTimes(t *testing.T, env dsse.Envelope, key *ecdsa.PrivateKey, tsa *testTSA) []time.Time {
	t.Helper()
	v, err := cryptoutil.NewVerifier(&key.PublicKey)
	require.NoError(t, err)
	checked, err := env.Verify(
		dsse.VerifyWithVerifiers(v),
		dsse.VerifyWithTimestampVerifiers(timestamp.NewVerifier(timestamp.VerifyWithCerts([]*x509.Certificate{tsa.root}))),
		dsse.VerifyWithThreshold(1))
	require.NoError(t, err)
	var times []time.Time
	for _, c := range checked {
		times = append(times, c.VerifiedTimestamps...)
	}
	return times
}

var maxAgeHour = &policy.TimestampConstraint{MaxAge: "1h"}

// The root cause, reproduced: cosign attach and cosign download decode the
// envelope into a struct with only keyid and sig (go-securesystemslib
// dsse.Signature; cosign pkg/cosign/fetch.go AttestationPayload) and
// re-marshal it. The timestamp is gone and timestampConstraint fails.
func TestCosignStyleReserializationLosesTheTimestamp(t *testing.T) {
	tsa := newTestTSA(t)
	env, key := signedVSA(t, tsa)
	require.NoError(t, maxAgeHour.Check(verifiedTimes(t, env, key, tsa), time.Now()), "the original passes")

	raw, err := json.Marshal(env)
	require.NoError(t, err)
	var cosignShape struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	require.NoError(t, json.Unmarshal(raw, &cosignShape))
	stripped, err := json.Marshal(cosignShape)
	require.NoError(t, err)
	var back dsse.Envelope
	require.NoError(t, json.Unmarshal(stripped, &back))

	require.Empty(t, back.Signatures[0].Timestamps)
	require.Error(t, maxAgeHour.Check(verifiedTimes(t, back, key, tsa), time.Now()))
}

func TestRoundTripKeepsEverythingTheSignatureAndTimestampCover(t *testing.T) {
	tsa := newTestTSA(t)
	env, key := signedVSA(t, tsa)

	b, err := FromEnvelope(env)
	require.NoError(t, err)
	back, err := ToEnvelope(b)
	require.NoError(t, err)

	require.Equal(t, env, back, "payload, type, keyid, sig and the token come back unchanged")
	require.Equal(t, env.Signatures[0].Timestamps[0].Data, back.Signatures[0].Timestamps[0].Data, "token bytes are identical")
	times := verifiedTimes(t, back, key, tsa)
	require.Len(t, times, 1)
	require.NoError(t, maxAgeHour.Check(times, time.Now()), "timestampConstraint passes on the envelope read back from the bundle")

	again, err := FromEnvelope(back)
	require.NoError(t, err)
	require.Equal(t, b, again, "the bundle is deterministic, so a re-attach writes the same bytes")
}

// A certificate-backed signature keeps its keyid: the bundle has no hint
// field next to a certificate, so the keyid rides on the DSSE signature.
func TestRoundTripKeepsACertificateSignaturesKeyID(t *testing.T) {
	tsa := newTestTSA(t)
	env, key := signedVSA(t, tsa)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	env.Signatures[0].Certificate = pem.EncodeToMemory(&pem.Block{Type: dsse.PemTypeCertificate, Bytes: der})
	require.NotEmpty(t, env.Signatures[0].KeyID)

	b, err := FromEnvelope(env)
	require.NoError(t, err)
	back, err := ToEnvelope(b)
	require.NoError(t, err)
	require.Equal(t, env, back)
}

// The bundle is what cosign v3 and Kyverno's SigstoreBundle verifier read,
// both through sigstore-go. Verify it there, with the timestamp required.
func TestSigstoreGoVerifiesTheBundleAndItsTimestamp(t *testing.T) {
	tsa := newTestTSA(t)
	env, key := signedVSA(t, tsa)
	digest, err := hex.DecodeString(subjectHex)
	require.NoError(t, err)

	verifyBundle := func(env dsse.Envelope) error {
		raw, err := FromEnvelope(env)
		require.NoError(t, err)
		var b bundle.Bundle
		require.NoError(t, b.UnmarshalJSON(raw))
		sv, err := signature.LoadVerifier(&key.PublicKey, crypto.SHA256)
		require.NoError(t, err)
		keyMaterial := root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) {
			return root.NewExpiringKey(sv, time.Time{}, time.Time{}), nil
		})
		tm := root.TrustedMaterialCollection{keyMaterial, &tsaMaterial{tsa: &root.SigstoreTimestampingAuthority{
			Root: tsa.root, Leaf: tsa.leaf, ValidityPeriodStart: time.Now().Add(-time.Hour),
		}}}
		v, err := verify.NewVerifier(tm, verify.WithSignedTimestamps(1))
		require.NoError(t, err)
		_, err = v.Verify(&b, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithKey()))
		return err
	}

	require.NoError(t, verifyBundle(env))

	// Controls: no timestamp, and a token over a different signature.
	untimed := env
	untimed.Signatures = []dsse.Signature{env.Signatures[0]}
	untimed.Signatures[0].Timestamps = nil
	require.Error(t, verifyBundle(untimed))

	other, _ := signedVSA(t, tsa)
	swapped := env
	swapped.Signatures = []dsse.Signature{env.Signatures[0]}
	swapped.Signatures[0].Timestamps = other.Signatures[0].Timestamps
	require.Error(t, verifyBundle(swapped))
}

type tsaMaterial struct {
	root.BaseTrustedMaterial
	tsa root.TimestampingAuthority
}

func (m *tsaMaterial) TimestampingAuthorities() []root.TimestampingAuthority {
	return []root.TimestampingAuthority{m.tsa}
}

func TestFromEnvelopeRefusesWhatABundleCannotCarry(t *testing.T) {
	tsa := newTestTSA(t)
	env, _ := signedVSA(t, tsa)

	two := env
	two.Signatures = []dsse.Signature{env.Signatures[0], env.Signatures[0]}
	_, err := FromEnvelope(two)
	require.ErrorContains(t, err, "one signature")

	inter := env
	inter.Signatures = []dsse.Signature{env.Signatures[0]}
	inter.Signatures[0].Intermediates = [][]byte{[]byte("x")}
	_, err = FromEnvelope(inter)
	require.ErrorContains(t, err, "intermediate")

	odd := env
	odd.Signatures = []dsse.Signature{env.Signatures[0]}
	odd.Signatures[0].Timestamps = []dsse.SignatureTimestamp{{Type: "other", Data: []byte{1}}}
	_, err = FromEnvelope(odd)
	require.ErrorContains(t, err, "no place")
}

func TestToEnvelopeRefusesOtherBundles(t *testing.T) {
	tsa := newTestTSA(t)
	env, _ := signedVSA(t, tsa)
	b, err := FromEnvelope(env)
	require.NoError(t, err)

	_, err = ToEnvelope(bytes.Replace(b, []byte("v0.3"), []byte("v0.2"), 1))
	require.ErrorContains(t, err, "media type")

	_, err = ToEnvelope([]byte(`{"mediaType":"` + MediaType + `","messageSignature":{"signature":"AA=="}}`))
	require.ErrorContains(t, err, "no DSSE envelope")

	// A response that was not granted carries no token: refuse, never read it as untimed.
	rejected, err := asn1.Marshal(struct {
		Status struct{ Status int }
	}{Status: struct{ Status int }{Status: 2}})
	require.NoError(t, err)
	_, err = unwrapToken(rejected)
	require.ErrorContains(t, err, "carries no token")
}
