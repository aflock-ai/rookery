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
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/require"
)

const subjectHex = "2144aecbbe862f17a48f248b150c2f1daa2e8dc8b5ca4a68451a1c6874d365d6"

type testTSA = bundletest.TSA

func newTestTSA(t *testing.T) *testTSA { return bundletest.NewTSA(t) }

// signedVSA is a key-signed, TSA-timestamped envelope over an in-toto
// statement about subjectHex: the shape the POC attaches.
func signedVSA(t *testing.T, tsa *testTSA) (dsse.Envelope, *ecdsa.PrivateKey) {
	t.Helper()
	return bundletest.Signed(t, tsa, subjectHex, bundletest.VSAType, map[string]any{"verificationResult": "PASSED"})
}

var verifiedTimes = bundletest.VerifiedTimes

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
			Root: tsa.Root, Leaf: tsa.Leaf, ValidityPeriodStart: time.Now().Add(-time.Hour),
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
