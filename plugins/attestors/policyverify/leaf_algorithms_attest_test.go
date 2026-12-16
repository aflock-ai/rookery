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

package policyverify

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
	"encoding/pem"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/policysig"
	"github.com/aflock-ai/rookery/attestation/slsa"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	digitimestamp "github.com/digitorus/timestamp"
	"github.com/stretchr/testify/require"
)

// laCert issues tmpl under parent (self-signed when parent is nil) for pub.
func laCert(t *testing.T, tmpl, parent *x509.Certificate, pub any, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tmpl.SerialNumber = serial
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func laPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// laStamper is an RFC 3161 TSA: it returns a real token over the signature
// it is given, signed by its leaf, which the policy's TSA root issued.
type laStamper struct {
	leaf *x509.Certificate
	key  *ecdsa.PrivateKey
}

func (s laStamper) Timestamp(_ context.Context, r io.Reader) ([]byte, error) {
	sig, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(sig)
	ts := digitimestamp.Timestamp{
		HashAlgorithm: crypto.SHA256, HashedMessage: d[:], Time: time.Now(),
		Policy: asn1.ObjectIdentifier{1, 2, 3, 4, 1}, AddTSACertificate: true,
	}
	resp, err := ts.CreateResponseWithOpts(s.leaf, s.key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	parsed, err := digitimestamp.ParseResponse(resp)
	if err != nil {
		return nil, err
	}
	return parsed.RawToken, nil
}

var _ timestamp.Timestamper = laStamper{}

// Through the attestor's own entry point (#25839): Attest must hand the
// root's declared leaf algorithms to the verified source it reads every
// collection through. One build collection, signed by a P-384 leaf hashing
// SHA-256 and timestamped by the policy's TSA, satisfies the step under a
// root that declares nothing or ecdsa-p384-sha256, and fails it under a root
// declaring only ecdsa-p384-sha384. Without policy.LeafAlgorithmOptions in
// the options Attest passes to source.NewVerifiedSource, the P-384 leaf is
// verified under the inferred SHA-256 scheme and the last case passes.
func TestAttestHoldsCollectionsToTheRootsDeclaredAlgorithms(t *testing.T) {
	newKey := func(c elliptic.Curve) *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		require.NoError(t, err)
		return k
	}
	caTmpl := func(cn string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	}
	rootKey, tsaRootKey, tsaKey, leafKey := newKey(elliptic.P256()), newKey(elliptic.P256()), newKey(elliptic.P256()), newKey(elliptic.P384())
	root := laCert(t, caTmpl("leaf-alg root"), nil, &rootKey.PublicKey, rootKey)
	tsaRoot := laCert(t, caTmpl("leaf-alg tsa root"), nil, &tsaRootKey.PublicKey, tsaRootKey)
	tsaLeaf := laCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "leaf-alg tsa"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}},
		tsaRoot, &tsaKey.PublicKey, tsaRootKey)
	leaf := laCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "builder"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}},
		root, &leafKey.PublicKey, rootKey)

	signer, err := cryptoutil.NewSigner(leafKey, cryptoutil.SignWithHash(crypto.SHA256), cryptoutil.SignWithCertificate(leaf))
	require.NoError(t, err)
	// pvSigned's build collection at pvC, signed again by the P-384 leaf
	// with a token from the policy's TSA.
	k := newABKey(t)
	payload := pvSigned(t, k.signer, "build", pvC, pvP, 0).Payload
	collection, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload),
		dsse.SignWithSigners(signer), dsse.SignWithTimestampers(laStamper{leaf: tsaLeaf, key: tsaKey}))
	require.NoError(t, err)

	attest := func(t *testing.T, leafAlgorithms ...string) (*Attestor, error) {
		t.Helper()
		pol := policy.Policy{
			Roots:                map[string]policy.Root{"r": {Certificate: laPEM(root), LeafAlgorithms: leafAlgorithms}},
			TimestampAuthorities: map[string]policy.Root{"t": {Certificate: laPEM(tsaRoot)}},
			Steps: map[string]policy.Step{"build": {
				Name: "build",
				Functionaries: []policy.Functionary{{Type: "root", CertConstraint: policy.CertConstraint{
					CommonName: "*", DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"},
					URIs: []string{"*"}, Roots: []string{"r"},
				}}},
				Attestations: []policy.Attestation{{Type: pvBuildType}},
			}},
		}
		pol.Expires.Time = time.Now().Add(time.Hour)
		raw, err := json.Marshal(pol)
		require.NoError(t, err)
		polEnv, err := dsse.Sign(uriPolicyV01, bytes.NewReader(raw), dsse.SignWithSigners(k.signer))
		require.NoError(t, err)
		mem := source.NewMemorySource()
		require.NoError(t, mem.LoadEnvelope("build", collection))
		a := New()
		a.SetPolicyEnvelope(polEnv)
		a.SetPolicyVerificationOptions(policysig.NewVerifyPolicySignatureOptions(
			policysig.VerifyWithPolicyVerifiers([]cryptoutil.Verifier{k.verifier})))
		a.SetSubjectDigests([]cryptoutil.DigestSet{sha1Seed(pvC)})
		a.SetCollectionSource(mem)
		actx, err := attestation.NewContext("leaf-algorithms-attest", nil)
		require.NoError(t, err)
		return a, a.Attest(actx)
	}

	for _, ids := range [][]string{nil, {"ecdsa-p384-sha256"}} {
		a, err := attest(t, ids...)
		require.NoError(t, err, "declared %v: the P-384 leaf signed SHA-256", ids)
		require.Equal(t, slsa.PassedVerificationResult, a.VerificationResult, "declared %v", ids)
		require.Len(t, a.stepResults["build"].Passed, 1, "declared %v", ids)
	}

	a, err := attest(t, "ecdsa-p384-sha384")
	require.NoError(t, err, "a failed step is a FAILED verdict, not an error")
	require.Equal(t, slsa.FailedVerificationResult, a.VerificationResult, "a root declaring only ecdsa-p384-sha384 admits no SHA-256 signature")
	require.Empty(t, a.stepResults["build"].Passed, "the step must fail: its one collection was not signed under the declared scheme")
}
