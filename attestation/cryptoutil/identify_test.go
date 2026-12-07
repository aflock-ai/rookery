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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // a SHA-1 signature is the unregistered shape under test
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signFor signs msg under the classical registry entry a with a fresh key
// (the RSA key is shared), using the standard library directly so the test
// does not lean on the code under test.
func signFor(t *testing.T, a Algorithm, rsaKey *rsa.PrivateKey, msg []byte) (crypto.PublicKey, []byte) {
	t.Helper()
	digest := func() []byte {
		h := a.hash.New()
		h.Write(msg)
		return h.Sum(nil)
	}
	switch a.Family {
	case FamilyECDSA:
		k, err := ecdsa.GenerateKey(a.curve, rand.Reader)
		require.NoError(t, err)
		sig, err := ecdsa.SignASN1(rand.Reader, k, digest())
		require.NoError(t, err)
		return &k.PublicKey, sig
	case FamilyEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		return pub, ed25519.Sign(priv, msg)
	case FamilyRSA:
		var sig []byte
		var err error
		if a.rsaScheme == SchemeRSAPKCS1v15 {
			sig, err = rsa.SignPKCS1v15(rand.Reader, rsaKey, a.hash, digest())
		} else {
			sig, err = rsa.SignPSS(rand.Reader, rsaKey, a.hash, digest(), pssOptions(a.hash))
		}
		require.NoError(t, err)
		return &rsaKey.PublicKey, sig
	}
	t.Fatalf("no classical signer for %s", a.ID)
	return nil, nil
}

// Every classical entry, verify-only ones included, is identified by its
// own id, and only that one: one RSA key fits all six RSA ids, so the
// signature's bytes decide. Nothing is counted as a verification.
func TestIdentifyAlgorithmEveryClassicalEntry(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	msg := []byte("DSSEv1 28 application/vnd.in-toto+json 2 {}")
	for _, a := range Algorithms() {
		if a.Family == FamilyMLDSA {
			continue // mldsa_test.go
		}
		t.Run(a.ID, func(t *testing.T) {
			pub, sig := signFor(t, a, rsaKey, msg)
			d := algorithmDelta(t, func() { assert.Equal(t, a.ID, IdentifyAlgorithm(pub, msg, sig)) })
			assert.Empty(t, d, "identification is not a verification and must not be counted")

			bad := append([]byte(nil), sig...)
			bad[len(bad)/2] ^= 0x01
			assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(pub, msg, bad), "tampered signature")
			assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(pub, []byte("other"), sig), "other message")
			assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(pub, msg, nil), "empty signature")
		})
	}
}

// A valid signature in a shape the registry does not list, a key from
// another pair, and keys no entry fits all label as unregistered.
func TestIdentifyAlgorithmOutsideTheRegistry(t *testing.T) {
	msg := []byte("payload")
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sum := sha1.Sum(msg) //nolint:gosec // see import
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	require.NoError(t, err)
	assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(&k.PublicKey, msg, sig), "P-256 over SHA-1")

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	good := sha256Sum(msg)
	sig, err = ecdsa.SignASN1(rand.Reader, k, good)
	require.NoError(t, err)
	assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(&other.PublicKey, msg, sig), "another key's signature")

	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	sig, err = ecdsa.SignASN1(rand.Reader, p224, good)
	require.NoError(t, err)
	assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(&p224.PublicKey, msg, sig), "P-224")

	for _, pub := range []crypto.PublicKey{nil, (*ecdsa.PublicKey)(nil), (*rsa.PublicKey)(nil), ed25519.PublicKey{1, 2}, "not a key"} {
		assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(pub, msg, []byte{1}), "%T", pub)
	}
}

func sha256Sum(b []byte) []byte {
	h := crypto.SHA256.New()
	h.Write(b)
	return h.Sum(nil)
}
