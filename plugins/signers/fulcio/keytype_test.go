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

package fulcio

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

func ed25519PublicKeyForTest() ed25519.PublicKey {
	return make(ed25519.PublicKey, ed25519.PublicKeySize)
}

func requestedKey(t *testing.T, f *echoFulcio) *ecdsa.PublicKey {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	block, _ := pem.Decode([]byte(f.key))
	require.NotNil(t, block)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	ec, ok := pub.(*ecdsa.PublicKey)
	require.True(t, ok)
	return ec
}

// key-type p384 (docs/design/planned/pqc-pki-v2.md §3.3): the leaf is for a
// P-384 key, the proof of possession verifies the way Fulcio checks it (the
// key's default algorithm, SHA-384), and envelope signatures still verify with
// rookery's default SHA-256 verifier, which every shipped cilock uses.
func TestKeyTypeP384(t *testing.T) {
	f := newEchoFulcio(t)
	s, err := New(WithFulcioURL(f.URL), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true), WithKeyType("p384")).Signer(context.Background())
	require.NoError(t, err)

	pub := requestedKey(t, f)
	require.Equal(t, elliptic.P384(), pub.Curve)

	// Fulcio checks the proof with sigstore's default verifier for the key,
	// which for P-384 is ECDSA over the SHA-384 of the subject.
	f.mu.Lock()
	proof := f.proof
	f.mu.Unlock()
	digest := sha512.Sum384([]byte("a@b.c"))
	require.True(t, ecdsa.VerifyASN1(pub, digest[:], proof), "Fulcio checks a P-384 proof with SHA-384")
	sha256Digest := sha256.Sum256([]byte("a@b.c"))
	require.False(t, ecdsa.VerifyASN1(pub, sha256Digest[:], proof), "a SHA-256 proof would be refused")

	msg := []byte("dsse pae bytes")
	sig, err := s.Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	v, err := cryptoutil.NewVerifier(pub)
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig), "a shipped verifier (SHA-256) must verify a P-384 envelope signature")
	// Pinned independently of this build's verifier: shipped cilock binaries
	// check ECDSA over SHA-256 whatever the curve, so the envelope must stay
	// SHA-256 even if signer and verifier here both changed hash together.
	msgDigest := sha256.Sum256(msg)
	require.True(t, ecdsa.VerifyASN1(pub, msgDigest[:], sig), "the P-384 envelope signature must be over SHA-256")
}

// A key no signing registry entry fits is refused before Fulcio is asked.
func TestProofHashRefusesAKeyNoSigningAlgorithmFits(t *testing.T) {
	_, err := proofHash(ed25519PublicKeyForTest())
	require.ErrorContains(t, err, "no signing algorithm")
	_, err = proofHash(&p256Key(t).PublicKey)
	require.NoError(t, err)
}

func TestKeyTypeDefaultIsP256(t *testing.T) {
	for _, kt := range []string{"", "p256"} {
		f := newEchoFulcio(t)
		_, err := New(WithFulcioURL(f.URL), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true), WithKeyType(kt)).Signer(context.Background())
		require.NoError(t, err)
		require.Equal(t, elliptic.P256(), requestedKey(t, f).Curve, "key type %q", kt)
	}
}

func TestKeyTypeUnknownIsRefusedBeforeAnyRequest(t *testing.T) {
	url, calls := cannedFulcio(t)
	_, err := New(WithFulcioURL(url), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true), WithKeyType("p521")).Signer(context.Background())
	require.ErrorContains(t, err, "unknown key type")
	require.Zero(t, *calls)
}
