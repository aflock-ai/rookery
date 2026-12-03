// jade:ring local

// Copyright 2026 The Witness Contributors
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

package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"io"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The ids and wire names are a contract with stored evidence, policies and
// metrics: a rename is a breaking change, so the table is pinned here in full.
type registryWire struct {
	x509   x509.SignatureAlgorithm
	jose   string
	cose   int
	awskms string
}

func TestAlgorithmRegistryWireNames(t *testing.T) {
	want := map[string]registryWire{
		"ecdsa-p256-sha256": {x509.ECDSAWithSHA256, "ES256", -7, "ECDSA_SHA_256"},
		"ecdsa-p384-sha384": {x509.ECDSAWithSHA384, "ES384", -35, "ECDSA_SHA_384"},
		"ecdsa-p521-sha512": {x509.ECDSAWithSHA512, "ES512", -36, "ECDSA_SHA_512"},
		"ecdsa-p384-sha256": {x509.ECDSAWithSHA256, "", 0, ""},
		"ecdsa-p521-sha256": {x509.ECDSAWithSHA256, "", 0, ""},
		"ed25519":           {x509.PureEd25519, "EdDSA", -8, "ED25519_SHA_512"},
		"rsa-pss-sha256":    {x509.SHA256WithRSAPSS, "PS256", -37, "RSASSA_PSS_SHA_256"},
		"rsa-pss-sha384":    {x509.SHA384WithRSAPSS, "PS384", -38, "RSASSA_PSS_SHA_384"},
		"rsa-pss-sha512":    {x509.SHA512WithRSAPSS, "PS512", -39, "RSASSA_PSS_SHA_512"},
		"rsa-pkcs1-sha256":  {x509.SHA256WithRSA, "RS256", -257, "RSASSA_PKCS1_V1_5_SHA_256"},
		"rsa-pkcs1-sha384":  {x509.SHA384WithRSA, "RS384", -258, "RSASSA_PKCS1_V1_5_SHA_384"},
		"rsa-pkcs1-sha512":  {x509.SHA512WithRSA, "RS512", -259, "RSASSA_PKCS1_V1_5_SHA_512"},
	}
	for id, w := range mldsaWireNames() {
		want[id] = w
	}
	got := Algorithms()
	gotIDs := map[string]bool{}
	for _, a := range got {
		gotIDs[a.ID] = true
	}
	wantIDs := map[string]bool{}
	for id := range want {
		wantIDs[id] = true
	}
	require.Equal(t, wantIDs, gotIDs)
	require.Len(t, got, len(want), "duplicate registry id")
	idRe := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	for _, a := range got {
		w, ok := want[a.ID]
		require.Truef(t, ok, "unexpected registry id %q", a.ID)
		assert.Regexp(t, idRe, a.ID)
		assert.Equal(t, w.x509, a.X509, a.ID)
		assert.Equal(t, w.jose, a.JOSE, a.ID)
		assert.Equal(t, w.cose, a.COSE, a.ID)
		assert.Equal(t, w.awskms, a.AWSKMS, a.ID)
		// ML-DSA is the only quantum-safe family, and the only one a
		// binary can lack (GOFIPS140=v1.0.0 stubs it).
		assert.Equal(t, a.Family == FamilyMLDSA, a.QuantumSafe, a.ID)
		assert.Equal(t, a.Family != FamilyMLDSA || mldsaAvailable(), a.Available(), a.ID)
		b, ok := LookupAlgorithm(a.ID)
		require.True(t, ok)
		assert.Equal(t, a.ID, b.ID)
	}
	miss, ok := LookupAlgorithm("ecdsa-p256-sha1")
	assert.False(t, ok)
	assert.False(t, miss.Available(), "a lookup miss must not read as available")
	assert.False(t, miss.MatchKey(nil))
	_, ok = LookupAlgorithm("")
	assert.False(t, ok)
}

// Algorithms hands out a copy: a caller cannot edit the registry.
func TestAlgorithmsReturnsCopy(t *testing.T) {
	a := Algorithms()
	a[0].ID = "tampered"
	_, ok := LookupAlgorithm("tampered")
	assert.False(t, ok)
	assert.NotEqual(t, "tampered", Algorithms()[0].ID)
}

func TestAlgorithmMatchKey(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keys := map[string]crypto.PublicKey{
		"p256": &p256.PublicKey, "p384": &p384.PublicKey, "ed25519": edPub, "rsa": &rsaKey.PublicKey,
		"nil": nil, "rsa-value": rsaKey.PublicKey, "ecdsa-private": p256,
	}
	for _, a := range Algorithms() {
		for name, k := range keys {
			var want bool
			switch name {
			case "p256":
				want = a.ID == "ecdsa-p256-sha256"
			case "p384":
				want = a.ID == "ecdsa-p384-sha384" || a.ID == "ecdsa-p384-sha256"
			case "ed25519":
				want = a.ID == "ed25519"
			case "rsa":
				// One RSA key fits every RSA id: MatchKey cannot choose a scheme.
				want = a.Family == FamilyRSA
			}
			assert.Equalf(t, want, a.MatchKey(k), "%s MatchKey(%s)", a.ID, name)
		}
	}
}

func TestInferAlgorithm(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	cases := []struct {
		pub    crypto.PublicKey
		hash   crypto.Hash
		scheme string
		want   string
	}{
		{&p256.PublicKey, crypto.SHA256, "", "inferred:ecdsa-p256-sha256"},
		// A key carrying the generic parameters of a named curve is that curve.
		{&ecdsa.PublicKey{Curve: elliptic.P256().Params(), X: p256.X, Y: p256.Y}, crypto.SHA256, "", "inferred:ecdsa-p256-sha256"},
		// A copy of the parameters is not the registered curve.
		{&ecdsa.PublicKey{Curve: copyParams(elliptic.P256()), X: p256.X, Y: p256.Y}, crypto.SHA256, "", "inferred:unregistered"},
		{&ecdsa.PublicKey{X: p256.X, Y: p256.Y}, crypto.SHA256, "", "inferred:unregistered"},
		{&p384.PublicKey, crypto.SHA384, "", "inferred:ecdsa-p384-sha384"},
		{&p384.PublicKey, crypto.SHA256, "", "inferred:ecdsa-p384-sha256"},
		{edPub, crypto.SHA256, "", "inferred:ed25519"},
		{edPub, 0, "", "inferred:ed25519"},
		{&rsaKey.PublicKey, crypto.SHA256, SchemeRSAPSS, "inferred:rsa-pss-sha256"},
		{&rsaKey.PublicKey, crypto.SHA512, SchemeRSAPKCS1v15, "inferred:rsa-pkcs1-sha512"},
		// Shapes the registry does not name fold into one bounded label.
		{&p256.PublicKey, crypto.SHA1, "", "inferred:unregistered"},
		{&p256.PublicKey, crypto.SHA384, "", "inferred:unregistered"},
		{&p224.PublicKey, crypto.SHA256, "", "inferred:unregistered"},
		{&rsaKey.PublicKey, crypto.SHA1, SchemeRSAPKCS1v15, "inferred:unregistered"},
		{&rsaKey.PublicKey, crypto.SHA256, "RSASSA-RAW", "inferred:unregistered"},
		{&rsaKey.PublicKey, crypto.SHA256, "", "inferred:unregistered"},
		{nil, crypto.SHA256, "", "inferred:unregistered"},
		{"not a key", crypto.SHA256, "", "inferred:unregistered"},
	}
	for _, c := range cases {
		assert.Equalf(t, c.want, inferAlgorithm(c.pub, c.hash, c.scheme), "%T %v %q", c.pub, c.hash, c.scheme)
	}
}

func algorithmDelta(t *testing.T, fn func()) map[string]int64 {
	t.Helper()
	before := AlgorithmVerifications()
	fn()
	after := AlgorithmVerifications()
	out := map[string]int64{}
	for k, n := range after {
		if d := n - before[k]; d != 0 {
			out[k] = d
		}
	}
	return out
}

// Every verifier records the id it verified under, once per signature that
// verified, and nothing for one that did not. Observe only: the verdicts are
// the ones the verifiers returned before the registry existed.
func TestVerifiersRecordAlgorithm(t *testing.T) {
	msg := []byte("registry observe")
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	type tc struct {
		name   string
		signer Signer
		verify Verifier
		want   string
	}
	pkcs1Signer := &pkcs1TestSigner{priv: rsaKey}
	cases := []tc{
		{"p256", NewECDSASigner(p256, crypto.SHA256), NewECDSAVerifier(&p256.PublicKey, crypto.SHA256), "inferred:ecdsa-p256-sha256"},
		// rookery's default signer hashes SHA-256 on every curve; that
		// evidence must keep verifying under the legacy id.
		{"p384-default", mustSigner(t, p384), mustVerifier(t, &p384.PublicKey), "inferred:ecdsa-p384-sha256"},
		{"p384-sha384", NewECDSASigner(p384, crypto.SHA384), NewECDSAVerifier(&p384.PublicKey, crypto.SHA384), "inferred:ecdsa-p384-sha384"},
		{"ed25519", NewED25519Signer(edPriv), NewED25519Verifier(edPriv.Public().(ed25519.PublicKey)), "inferred:ed25519"},
		{"rsa-pss", NewRSASigner(rsaKey, crypto.SHA256), NewRSAVerifier(&rsaKey.PublicKey, crypto.SHA256), "inferred:rsa-pss-sha256"},
		{"rsa-pkcs1", pkcs1Signer, NewRSAVerifierWithOptions(&rsaKey.PublicKey, crypto.SHA256, WithPKCS1v15()), "inferred:rsa-pkcs1-sha256"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sig, err := c.signer.Sign(bytes.NewReader(msg))
			require.NoError(t, err)
			d := algorithmDelta(t, func() {
				require.NoError(t, c.verify.Verify(bytes.NewReader(msg), sig))
			})
			assert.Equal(t, map[string]int64{c.want: 1}, d)

			bad := append([]byte{}, sig...)
			bad[len(bad)/2] ^= 0xff
			d = algorithmDelta(t, func() {
				require.Error(t, c.verify.Verify(bytes.NewReader(msg), bad))
				require.Error(t, c.verify.Verify(bytes.NewReader([]byte("other")), sig))
			})
			assert.Empty(t, d, "a failed verification is not a use of the algorithm")
		})
	}
}

// A signer chooses its key and hash, so the label set it can produce must stay
// bounded: every unnamed shape lands on one label.
func TestAlgorithmLabelsBounded(t *testing.T) {
	msg := []byte("bounded")
	hashes := []crypto.Hash{crypto.SHA1, crypto.SHA224, crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA512_256, crypto.SHA3_256}
	curves := []elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()}
	seen := map[string]bool{}
	for _, c := range curves {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		require.NoError(t, err)
		for _, h := range hashes {
			if !h.Available() {
				continue
			}
			sig, err := NewECDSASigner(k, h).Sign(bytes.NewReader(msg))
			require.NoError(t, err)
			d := algorithmDelta(t, func() {
				require.NoError(t, NewECDSAVerifier(&k.PublicKey, h).Verify(bytes.NewReader(msg), sig))
			})
			require.Len(t, d, 1)
			for id := range d {
				seen[id] = true
			}
		}
	}
	allowed := map[string]bool{"inferred:unregistered": true}
	for _, a := range Algorithms() {
		allowed["inferred:"+a.ID] = true
	}
	for id := range seen {
		assert.Truef(t, allowed[id], "label %q is neither inferred:<registry id> nor inferred:unregistered", id)
	}
	assert.True(t, seen["inferred:unregistered"])
}

// The x509 verifier records through the key verifier it wraps.
func TestX509VerifierRecordsAlgorithm(t *testing.T) {
	root, rootKey, err := createRoot()
	require.NoError(t, err)
	inter, interKey, err := createIntermediate(root, rootKey)
	require.NoError(t, err)
	leaf, leafKey, err := createLeaf(inter, interKey)
	require.NoError(t, err)
	v, err := NewX509Verifier(leaf, []*x509.Certificate{inter}, []*x509.Certificate{root}, leaf.NotBefore.Add(1))
	require.NoError(t, err)
	msg := []byte("x509 observe")
	s, err := NewSigner(leafKey)
	require.NoError(t, err)
	sig, err := s.Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	d := algorithmDelta(t, func() { require.NoError(t, v.Verify(bytes.NewReader(msg), sig)) })
	assert.Equal(t, map[string]int64{"inferred:rsa-pss-sha256": 1}, d)
}

type pkcs1TestSigner struct{ priv *rsa.PrivateKey }

func (s *pkcs1TestSigner) KeyID() (string, error) { return "", nil }
func (s *pkcs1TestSigner) Sign(r io.Reader) ([]byte, error) {
	d, err := Digest(r, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return rsa.SignPKCS1v15(rand.Reader, s.priv, crypto.SHA256, d)
}
func (s *pkcs1TestSigner) Verifier() (Verifier, error) { return nil, nil }

func mustSigner(t *testing.T, k crypto.PrivateKey) Signer {
	t.Helper()
	s, err := NewSigner(k)
	require.NoError(t, err)
	return s
}

func mustVerifier(t *testing.T, k crypto.PublicKey) Verifier {
	t.Helper()
	v, err := NewVerifier(k)
	require.NoError(t, err)
	return v
}

func copyParams(c elliptic.Curve) *elliptic.CurveParams {
	p := *c.Params()
	return &p
}
