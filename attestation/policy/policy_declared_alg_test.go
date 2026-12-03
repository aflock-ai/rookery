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

package policy

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

func declaredKeyPolicy(t *testing.T, pub crypto.PublicKey, alg string, headers map[string]string) (Policy, string) {
	t.Helper()
	id, err := cryptoutil.GeneratePublicKeyID(pub, crypto.SHA256)
	require.NoError(t, err)
	return Policy{PublicKeys: map[string]PublicKey{id: {KeyID: id, Key: schemedPEM(t, pub, headers), Algorithm: alg}}}, id
}

// A publickeys entry's algorithm is the only input choosing how its
// signatures are checked (crypto-agility D-1). The undeclared P-384 verifier
// hashes SHA-256; declared ecdsa-p384-sha384 it accepts a SHA-384 signature
// and refuses the SHA-256 one, under the same key ID.
func TestPublicKeyDeclaredAlgorithmPicksTheScheme(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	msg := []byte("signed body")
	d256 := sha256.Sum256(msg)
	d384 := sha512.Sum384(msg)
	sig256, err := ecdsa.SignASN1(rand.Reader, key, d256[:])
	require.NoError(t, err)
	sig384, err := ecdsa.SignASN1(rand.Reader, key, d384[:])
	require.NoError(t, err)

	for _, c := range []struct {
		alg          string
		ok256, ok384 bool
	}{
		{"", true, false},
		{"ecdsa-p384-sha256", true, false},
		{"ecdsa-p384-sha384", false, true},
	} {
		p, id := declaredKeyPolicy(t, &key.PublicKey, c.alg, nil)
		verifiers, err := p.PublicKeyVerifiers(nil)
		require.NoError(t, err, c.alg)
		v := verifiers[id]
		require.NotNil(t, v, "verifier listed under its own key id with algorithm %q", c.alg)
		require.Equal(t, c.ok256, v.Verify(bytes.NewReader(msg), sig256) == nil, "%q sha256", c.alg)
		require.Equal(t, c.ok384, v.Verify(bytes.NewReader(msg), sig384) == nil, "%q sha384", c.alg)
	}
}

// A declaration the key does not fit, an id the registry does not list, and a
// PEM header that names another padding are refused when the policy loads,
// never at the first signature (D-2, fail closed).
func TestPublicKeyDeclaredAlgorithmRefusedAtLoad(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pkcs1 := map[string]string{cryptoutil.SignatureSchemeHeader: cryptoutil.SchemeRSAPKCS1v15}

	for name, c := range map[string]struct {
		pub     crypto.PublicKey
		alg     string
		headers map[string]string
	}{
		"ed25519 declared ecdsa":    {edPub, "ecdsa-p256-sha256", nil},
		"p256 declared ed25519":     {&p256.PublicKey, "ed25519", nil},
		"p384 declared p256":        {&p384.PublicKey, "ecdsa-p256-sha256", nil},
		"p256 declared p384":        {&p256.PublicKey, "ecdsa-p384-sha384", nil},
		"rsa declared ecdsa":        {&r.PublicKey, "ecdsa-p256-sha256", nil},
		"p256 declared rsa":         {&p256.PublicKey, "rsa-pss-sha256", nil},
		"pkcs1 header declared pss": {&r.PublicKey, "rsa-pss-sha256", pkcs1},
		"unregistered id":           {&p256.PublicKey, "ecdsa-p256-sha1", nil},
		"jose name":                 {&p256.PublicKey, "ES256", nil},
		"inferred label":            {&p256.PublicKey, "inferred:ecdsa-p256-sha256", nil},
		"padded id":                 {&p256.PublicKey, "ecdsa-p256-sha256 ", nil},
	} {
		p, _ := declaredKeyPolicy(t, c.pub, c.alg, c.headers)
		_, err := p.PublicKeyVerifiers(nil)
		require.Error(t, err, name)
	}
}

// A KMS key with no embedded PEM is verified through its provider, whose
// scheme the policy cannot pin; declaring an algorithm on one is refused.
func TestPublicKeyDeclaredAlgorithmNeedsEmbeddedKMSPEM(t *testing.T) {
	registerSchemeTestKMS(t)
	p := Policy{PublicKeys: map[string]PublicKey{schemeTestKMSRef: {KeyID: schemeTestKMSRef, Algorithm: "rsa-pss-sha256"}}}
	_, err := p.PublicKeyVerifiers(nil)
	require.ErrorContains(t, err, "embedded")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	msg := []byte("signed body")
	pkcs1Sig, pssSig := rsaSignatures(t, key, msg)
	p = Policy{PublicKeys: map[string]PublicKey{schemeTestKMSRef: {
		KeyID: schemeTestKMSRef, Key: schemedPEM(t, &key.PublicKey, nil), Algorithm: "rsa-pkcs1-sha256",
	}}}
	verifiers, err := p.PublicKeyVerifiers(nil)
	require.NoError(t, err)
	v := verifiers[schemeTestKMSRef]
	kid, err := v.KeyID()
	require.NoError(t, err)
	require.Equal(t, schemeTestKMSRef, kid)
	require.NoError(t, v.Verify(bytes.NewReader(msg), pkcs1Sig))
	require.Error(t, v.Verify(bytes.NewReader(msg), pssSig))
}

// RequireDeclaredAlgorithms refuses a publickeys entry with no algorithm, the
// empty string included; off, the same entry loads as before.
func TestRequireDeclaredAlgorithmsRefusesUndeclaredKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	undeclared, _ := declaredKeyPolicy(t, &key.PublicKey, "", nil)
	declared, _ := declaredKeyPolicy(t, &key.PublicKey, "ecdsa-p256-sha256", nil)

	_, err = undeclared.PublicKeyVerifiers(nil)
	require.NoError(t, err)

	prev := Hardening()
	t.Cleanup(func() { SetHardening(prev) })
	h := prev
	h.RequireDeclaredAlgorithms = true
	SetHardening(h)

	_, err = undeclared.PublicKeyVerifiers(nil)
	require.ErrorContains(t, err, "declares no algorithm")
	_, err = declared.PublicKeyVerifiers(nil)
	require.NoError(t, err)
}

// The field round-trips under its JSON name and is omitted when empty, so a
// policy that does not declare serializes byte for byte as before.
func TestPublicKeyAlgorithmJSON(t *testing.T) {
	b, err := json.Marshal(PublicKey{KeyID: "k", Key: []byte("x")})
	require.NoError(t, err)
	require.NotContains(t, string(b), "algorithm")
	var pk PublicKey
	require.NoError(t, json.Unmarshal([]byte(`{"keyid":"k","key":"eA==","algorithm":"ed25519"}`), &pk))
	require.Equal(t, "ed25519", pk.Algorithm)
}
