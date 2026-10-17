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

// Package bundletest makes timestamped cilock envelopes for tests: a real
// RFC 3161 authority, a signed in-toto statement, and the TSA times cilock's
// verifier accepts. Only tests import it.
package bundletest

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
	"encoding/json"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	dtimestamp "github.com/digitorus/timestamp"
	"github.com/stretchr/testify/require"
)

// VSAType is the predicate type the POC attaches.
const VSAType = "https://slsa.dev/verification_summary/v1"

// TSA issues real RFC 3161 tokens. Its leaf marks the timeStamping EKU
// critical, as RFC 3161 §2.3 requires and sigstore-go enforces.
type TSA struct {
	Root, Leaf *x509.Certificate
	// now is the authority's clock: the genTime its tokens carry. Nil is
	// time.Now.
	now func() time.Time
	key *ecdsa.PrivateKey
}

func NewTSA(t *testing.T) *TSA {
	t.Helper()
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test tsa root"},
		NotBefore: now.AddDate(-10, 0, 0), NotAfter: now.Add(time.Hour),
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
		NotBefore: now.AddDate(-10, 0, 0), NotAfter: now.Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	return &TSA{Root: root, Leaf: leaf, key: leafKey}
}

// At is the same authority with its clock reading genTime, so the tokens it
// issues say genTime: a signer whose clock disagrees with the authority's.
func (a *TSA) At(genTime time.Time) *TSA {
	c := *a
	c.now = func() time.Time { return genTime }
	return &c
}

func (a *TSA) clock() time.Time {
	if a.now == nil {
		return time.Now()
	}
	return a.now()
}

// Timestamp implements timestamp.Timestamper the way TSPTimestamper does:
// it returns the bare token, which is what cilock stores in the envelope.
func (a *TSA) Timestamp(_ context.Context, r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	ts := dtimestamp.Timestamp{
		HashAlgorithm: crypto.SHA256, HashedMessage: h[:], Time: a.clock(),
		Policy: asn1.ObjectIdentifier{1, 2, 3, 4, 1}, AddTSACertificate: true,
	}
	resp, err := ts.CreateResponseWithOpts(a.Leaf, a.key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	parsed, err := dtimestamp.ParseResponse(resp)
	if err != nil {
		return nil, err
	}
	return parsed.RawToken, nil
}

// Signed returns an envelope signed by a fresh key and timestamped by tsa,
// over an in-toto statement of predicateType about the sha256 subjectHex.
func Signed(t *testing.T, tsa *TSA, subjectHex, predicateType string, predicate map[string]any) (dsse.Envelope, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return SignedBy(t, key, tsa, subjectHex, predicateType, predicate), key
}

// SignedBy is Signed with a given key.
func SignedBy(t *testing.T, key *ecdsa.PrivateKey, tsa *TSA, subjectHex, predicateType string, predicate map[string]any) dsse.Envelope {
	t.Helper()
	signer, err := cryptoutil.NewSigner(key)
	require.NoError(t, err)
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"subject":       []any{map[string]any{"name": "image", "digest": map[string]string{"sha256": subjectHex}}},
		"predicateType": predicateType,
		"predicate":     predicate,
	})
	require.NoError(t, err)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(stmt),
		dsse.SignWithSigners(signer), dsse.SignWithTimestampers(tsa))
	require.NoError(t, err)
	require.Len(t, env.Signatures, 1)
	require.Len(t, env.Signatures[0].Timestamps, 1)
	return env
}

// VerifiedTimes runs cilock's envelope verification with tsa trusted and
// returns the TSA times it accepted: what a policy timestampConstraint reads.
func VerifiedTimes(t *testing.T, env dsse.Envelope, key *ecdsa.PrivateKey, tsa *TSA) []time.Time {
	t.Helper()
	v, err := cryptoutil.NewVerifier(&key.PublicKey)
	require.NoError(t, err)
	checked, err := env.Verify(
		dsse.VerifyWithVerifiers(v),
		dsse.VerifyWithTimestampVerifiers(timestamp.NewVerifier(timestamp.VerifyWithCerts([]*x509.Certificate{tsa.Root}))),
		dsse.VerifyWithThreshold(1))
	require.NoError(t, err)
	var times []time.Time
	for _, c := range checked {
		times = append(times, c.VerifiedTimestamps...)
	}
	return times
}
