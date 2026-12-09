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

package cigate

import (
	"bytes"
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
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/assurance"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/stretchr/testify/require"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test platform root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return testCA{cert, key}
}

// leaf mints a signing certificate under the CA. acr "" records no level.
func (ca testCA) leaf(t *testing.T, emails []string, uris []string, acr string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		EmailAddresses: emails}
	for _, u := range uris {
		pu, err := url.Parse(u)
		require.NoError(t, err)
		tpl.URIs = append(tpl.URIs, pu)
	}
	if acr != "" {
		val, err := asn1.MarshalWithParams(acr, "utf8")
		require.NoError(t, err)
		tpl.ExtraExtensions = []pkix.Extension{{Id: assurance.OID, Value: val}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

var testPolicyPayload = []byte(`{"expires":"2099-01-01T00:00:00Z","steps":{"unit":{"name":"unit","functionaries":[],"attestations":[]}}}`)

func signPolicy(t *testing.T, payload []byte, signers ...cryptoutil.Signer) ([]byte, string, Trust, time.Time) {
	t.Helper()
	now := time.Now()
	env, err := dsse.Sign(policy.PolicyPredicate, bytes.NewReader(payload), dsse.SignWithSigners(signers...), dsse.SignWithTimestampers(timestamp.FakeTimestamper{T: now}))
	require.NoError(t, err)
	raw, err := json.Marshal(env)
	require.NoError(t, err)
	sum := sha256.Sum256(payload)
	return raw, hex.EncodeToString(sum[:]), Trust{Timestampers: []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: now}}}, now
}

func signerFor(t *testing.T, ca testCA, leaf *x509.Certificate, key *ecdsa.PrivateKey) cryptoutil.Signer {
	t.Helper()
	s, err := cryptoutil.NewSigner(key, cryptoutil.SignWithCertificate(leaf), cryptoutil.SignWithRoots([]*x509.Certificate{ca.cert}), cryptoutil.SignWithHash(crypto.SHA256))
	require.NoError(t, err)
	return s
}

func TestVerifyPolicyAdmitsAPersonAtAAL2(t *testing.T) {
	ca := newTestCA(t)
	for _, acr := range []string{"aal2", "aal3", "urn:testifysec:params:acr:nist-800-63b:aal2"} {
		leaf, key := ca.leaf(t, []string{"cole@example.com"}, nil, acr)
		raw, digest, tr, _ := signPolicy(t, testPolicyPayload, signerFor(t, ca, leaf, key))
		tr.Roots = []*x509.Certificate{ca.cert}
		pol, err := VerifyPolicy(raw, digest, tr)
		require.NoError(t, err, acr)
		require.Contains(t, pol.Steps, "unit")
	}
}

// Each refusal is the platform's own: the invariant "humans sign policies" is
// re-applied here, and a missing fact is a refusal, never a pass.
func TestVerifyPolicyRefusals(t *testing.T) {
	ca := newTestCA(t)
	other := newTestCA(t)
	cases := map[string]struct {
		emails, uris []string
		acr          string
		signWith     testCA
	}{
		"agent principal":   {[]string{"a@example.com"}, []string{"spiffe://platform/tenant/t/agent/a"}, "aal2", ca},
		"node principal":    {nil, []string{"spiffe://platform/tenant/t/node/n"}, "aal2", ca},
		"any workload uri":  {[]string{"a@example.com"}, []string{"spiffe://platform/something/else"}, "aal2", ca},
		"no email":          {nil, nil, "aal2", ca},
		"aal1":              {[]string{"a@example.com"}, nil, "aal1", ca},
		"no level recorded": {[]string{"a@example.com"}, nil, "", ca},
		"unknown level":     {[]string{"a@example.com"}, nil, "aal9", ca},
		"another CA":        {[]string{"a@example.com"}, nil, "aal2", other},
	}
	for name, tc := range cases {
		leaf, key := tc.signWith.leaf(t, tc.emails, tc.uris, tc.acr)
		raw, digest, tr, _ := signPolicy(t, testPolicyPayload, signerFor(t, tc.signWith, leaf, key))
		tr.Roots = []*x509.Certificate{ca.cert}
		_, err := VerifyPolicy(raw, digest, tr)
		require.ErrorIs(t, err, ErrPolicyUnverified, name)
	}
}

func TestVerifyPolicyBindsTheDigestTheAssignmentNames(t *testing.T) {
	ca := newTestCA(t)
	leaf, key := ca.leaf(t, []string{"a@example.com"}, nil, "aal2")
	raw, digest, tr, _ := signPolicy(t, testPolicyPayload, signerFor(t, ca, leaf, key))
	tr.Roots = []*x509.Certificate{ca.cert}
	other := sha256.Sum256([]byte("another policy"))
	for name, want := range map[string]string{"different": hex.EncodeToString(other[:]), "empty": "", "short": digest[:10], "extended": digest + "00"} {
		_, err := VerifyPolicy(raw, want, tr)
		require.ErrorIs(t, err, ErrPolicyUnverified, name)
	}
	_, err := VerifyPolicy(raw, "sha256:"+digest, tr)
	require.NoError(t, err, "the sha256: spelling of the same digest")
}

// A second signature that fails must not ride on the first one's success.
func TestVerifyPolicyEveryEnvelopeSignatureMustStand(t *testing.T) {
	ca := newTestCA(t)
	person, pkey := ca.leaf(t, []string{"a@example.com"}, nil, "aal2")
	agent, akey := ca.leaf(t, []string{"a@example.com"}, []string{"spiffe://platform/tenant/t/agent/a"}, "aal2")
	raw, digest, tr, _ := signPolicy(t, testPolicyPayload, signerFor(t, ca, person, pkey), signerFor(t, ca, agent, akey))
	tr.Roots = []*x509.Certificate{ca.cert}
	_, err := VerifyPolicy(raw, digest, tr)
	require.ErrorIs(t, err, ErrPolicyUnverified, "a person and an agent signed: the agent's signature refuses the release")
}

func TestVerifyPolicyFailsClosedWithoutTrust(t *testing.T) {
	ca := newTestCA(t)
	leaf, key := ca.leaf(t, []string{"a@example.com"}, nil, "aal2")
	raw, digest, tr, _ := signPolicy(t, testPolicyPayload, signerFor(t, ca, leaf, key))
	_, err := VerifyPolicy(raw, digest, tr) // no roots
	require.ErrorIs(t, err, ErrPolicyUnverified)
	tr.Roots = []*x509.Certificate{ca.cert}
	tr.Timestampers = nil
	_, err = VerifyPolicy(raw, digest, tr)
	require.ErrorIs(t, err, ErrPolicyUnverified, "no TSA: a short-lived leaf has no trusted signing time")
	for name, in := range map[string][]byte{"empty": nil, "not json": []byte("x"), "huge": bytes.Repeat([]byte("a"), maxPolicyEnvelope+1)} {
		tr.Timestampers = []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: time.Now()}}
		_, err = VerifyPolicy(in, digest, tr)
		require.ErrorIs(t, err, ErrPolicyUnverified, name)
	}
}

func TestVerifyPolicyRefusesATimestampOutsideTheLeafsLife(t *testing.T) {
	ca := newTestCA(t)
	leaf, key := ca.leaf(t, []string{"a@example.com"}, nil, "aal2")
	late := time.Now().Add(48 * time.Hour)
	env, err := dsse.Sign(policy.PolicyPredicate, bytes.NewReader(testPolicyPayload), dsse.SignWithSigners(signerFor(t, ca, leaf, key)), dsse.SignWithTimestampers(timestamp.FakeTimestamper{T: late}))
	require.NoError(t, err)
	raw, _ := json.Marshal(env)
	sum := sha256.Sum256(testPolicyPayload)
	_, err = VerifyPolicy(raw, hex.EncodeToString(sum[:]), Trust{Roots: []*x509.Certificate{ca.cert}, Timestampers: []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: late}}})
	require.ErrorIs(t, err, ErrPolicyUnverified)
}

// The type the envelope was signed under decides how its bytes are read; an
// unknown one is refused before the payload is decoded.
func TestVerifyPolicyRefusesAnUnknownPayloadType(t *testing.T) {
	ca := newTestCA(t)
	leaf, key := ca.leaf(t, []string{"a@example.com"}, nil, "aal2")
	now := time.Now()
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(testPolicyPayload), dsse.SignWithSigners(signerFor(t, ca, leaf, key)), dsse.SignWithTimestampers(timestamp.FakeTimestamper{T: now}))
	require.NoError(t, err)
	raw, _ := json.Marshal(env)
	sum := sha256.Sum256(testPolicyPayload)
	_, err = VerifyPolicy(raw, hex.EncodeToString(sum[:]), Trust{Roots: []*x509.Certificate{ca.cert}, Timestampers: []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: now}}})
	require.ErrorIs(t, err, ErrPolicyUnverified)
}

// A signature with no timestamp token, checked against a configured TSA, has no
// trusted signing time: a short-lived leaf cannot be shown to have been valid
// when it signed, so the release is refused even though the leaf is valid now.
func TestVerifyPolicyRefusesAnUntimestampedSignature(t *testing.T) {
	ca := newTestCA(t)
	leaf, key := ca.leaf(t, []string{"a@example.com"}, nil, "aal2")
	env, err := dsse.Sign(policy.PolicyPredicate, bytes.NewReader(testPolicyPayload), dsse.SignWithSigners(signerFor(t, ca, leaf, key)))
	require.NoError(t, err)
	raw, err := json.Marshal(env)
	require.NoError(t, err)
	sum := sha256.Sum256(testPolicyPayload)
	tr := Trust{Roots: []*x509.Certificate{ca.cert}, Timestampers: []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: time.Now()}}}
	_, err = VerifyPolicy(raw, hex.EncodeToString(sum[:]), tr)
	require.ErrorIs(t, err, ErrPolicyUnverified)
}

// Two person signatures at AAL2, one corrupted: the envelope still has a valid
// signer, and the release is refused all the same. Without the per-entry error
// check, a failed signature would ride on the good one.
func TestVerifyPolicyRefusesAReleaseWithACorruptedSignature(t *testing.T) {
	ca := newTestCA(t)
	l1, k1 := ca.leaf(t, []string{"a@example.com"}, nil, "aal2")
	l2, k2 := ca.leaf(t, []string{"b@example.com"}, nil, "aal2")
	now := time.Now()
	env, err := dsse.Sign(policy.PolicyPredicate, bytes.NewReader(testPolicyPayload),
		dsse.SignWithSigners(signerFor(t, ca, l1, k1), signerFor(t, ca, l2, k2)), dsse.SignWithTimestampers(timestamp.FakeTimestamper{T: now}))
	require.NoError(t, err)
	require.Len(t, env.Signatures, 2)
	sum := sha256.Sum256(testPolicyPayload)
	tr := Trust{Roots: []*x509.Certificate{ca.cert}, Timestampers: []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: now}}}
	good, _ := json.Marshal(env)
	_, err = VerifyPolicy(good, hex.EncodeToString(sum[:]), tr)
	require.NoError(t, err, "both signatures intact: two people signed")
	env.Signatures[1].Signature[0] ^= 0xff
	bad, _ := json.Marshal(env)
	_, err = VerifyPolicy(bad, hex.EncodeToString(sum[:]), tr)
	require.ErrorIs(t, err, ErrPolicyUnverified)
}

// A correctly signed, digest-matching policy that has expired is not a gate: the
// platform's verifier refuses it too, and running its steps would produce
// evidence Pushgate then refuses. One with no expiry is refused as well.
func TestVerifyPolicyRefusesAnExpiredPolicyAndOneWithNoExpiry(t *testing.T) {
	ca := newTestCA(t)
	leaf, key := ca.leaf(t, []string{"a@example.com"}, nil, "aal2")
	for name, payload := range map[string][]byte{
		"expired":   []byte(`{"expires":"2020-01-01T00:00:00Z","steps":{"unit":{"name":"unit","functionaries":[],"attestations":[]}}}`),
		"no expiry": []byte(`{"steps":{"unit":{"name":"unit","functionaries":[],"attestations":[]}}}`),
	} {
		raw, digest, tr, _ := signPolicy(t, payload, signerFor(t, ca, leaf, key))
		tr.Roots = []*x509.Certificate{ca.cert}
		_, err := VerifyPolicy(raw, digest, tr)
		require.ErrorIs(t, err, ErrPolicyUnverified, name)
	}
}
