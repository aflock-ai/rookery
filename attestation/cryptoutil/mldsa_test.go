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

//go:build go1.27

package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mldsaWireNames is the ML-DSA part of the pinned registry table. COSE values
// and JOSE names: RFC 9964 (IANA COSE Algorithms: ML-DSA-44/65/87 are
// -48/-49/-50). AWS KMS signs every ML-DSA key spec with ML_DSA_SHAKE_256
// (KMS developer guide, "ML-DSA key specs").
func mldsaWireNames() map[string]registryWire {
	return map[string]registryWire{
		"ml-dsa-44": {x509.MLDSA44, "ML-DSA-44", -48, "ML_DSA_SHAKE_256"},
		"ml-dsa-65": {x509.MLDSA65, "ML-DSA-65", -49, "ML_DSA_SHAKE_256"},
		"ml-dsa-87": {x509.MLDSA87, "ML-DSA-87", -50, "ML_DSA_SHAKE_256"},
	}
}

var mldsaParamSets = map[string]mldsa.Parameters{
	"ml-dsa-44": mldsa.MLDSA44(),
	"ml-dsa-65": mldsa.MLDSA65(),
	"ml-dsa-87": mldsa.MLDSA87(),
}

// skipWithoutMLDSA skips a test that needs ML-DSA keys in a binary whose FIPS
// module has none (GOFIPS140=v1.0.0); TestMLDSAUnavailableFailsClosed covers
// that binary.
func skipWithoutMLDSA(t *testing.T) {
	t.Helper()
	if !mldsaAvailable() {
		t.Skip("ML-DSA unavailable in this FIPS module (GOFIPS140=v1.0.0)")
	}
}

// Under GOFIPS140=v1.0.0 the ML-DSA ids stay listed but are not Available,
// and an ML-DSA public key is refused when parsed, never accepted as some
// other type. testdata/mldsa65-pub.pem is a fixed ML-DSA-65 key and
// testdata/mldsa44-cert.pem a self-signed ML-DSA-44 certificate.
func TestMLDSAUnavailableFailsClosed(t *testing.T) {
	for id := range mldsaParamSets {
		a, ok := LookupAlgorithm(id)
		require.True(t, ok)
		assert.Equal(t, mldsaAvailable(), a.Available(), id)
	}
	pemBytes, err := os.ReadFile("testdata/mldsa65-pub.pem")
	require.NoError(t, err)
	v, err := NewVerifierFromPEM(pemBytes)
	if mldsaAvailable() {
		require.NoError(t, err)
		_, ok := v.(*MLDSAVerifier)
		assert.True(t, ok, "got %T", v)
		return
	}
	require.ErrorIs(t, err, ErrMLDSAUnavailable)
	assert.Nil(t, v)

	// crypto/x509 parses an ML-DSA certificate even then, with a nil public
	// key; the verifier built from it is refused with the same error.
	certPEM, err := os.ReadFile("testdata/mldsa44-cert.pem")
	require.NoError(t, err)
	cert, err := TryParseCertificate(certPEM)
	require.NoError(t, err)
	nv, err := NewVerifier(cert)
	require.ErrorIs(t, err, ErrMLDSAUnavailable)
	assert.True(t, nv == nil, "a nil interface, not a typed-nil *X509Verifier")

	// A classical (ECDSA P-384) leaf an ML-DSA CA signed is refused by its
	// signature algorithm alone.
	leafPEM, err := os.ReadFile("testdata/ecdsa-leaf-mldsa-issuer.pem")
	require.NoError(t, err)
	leaf, err := TryParseCertificate(leafPEM)
	require.NoError(t, err)
	_, err = NewVerifier(leaf)
	require.ErrorIs(t, err, ErrMLDSAUnavailable)
}

func TestMLDSASignVerifyEveryParameterSet(t *testing.T) {
	skipWithoutMLDSA(t)
	msg := []byte("dsse pae bytes")
	for id, params := range mldsaParamSets {
		t.Run(id, func(t *testing.T) {
			sk, err := mldsa.GenerateKey(params)
			require.NoError(t, err)
			s, err := NewSigner(sk)
			require.NoError(t, err)
			sig, err := s.Sign(bytes.NewReader(msg))
			require.NoError(t, err)
			assert.Len(t, sig, params.SignatureSize())

			v, err := s.Verifier()
			require.NoError(t, err)
			d := algorithmDelta(t, func() { require.NoError(t, v.Verify(bytes.NewReader(msg), sig)) })
			assert.Equal(t, map[string]int64{"inferred:" + id: 1}, d)

			// The signature is pure ML-DSA with the empty context: the
			// standard library verifies it with nil options.
			require.NoError(t, mldsa.Verify(sk.PublicKey(), msg, sig, nil))

			// Tampered message, tampered signature, truncated signature.
			assert.ErrorAs(t, v.Verify(bytes.NewReader([]byte("other")), sig), &ErrVerifyFailed{})
			bad := append([]byte(nil), sig...)
			bad[len(bad)/2] ^= 0x01
			assert.ErrorAs(t, v.Verify(bytes.NewReader(msg), bad), &ErrVerifyFailed{})
			assert.ErrorAs(t, v.Verify(bytes.NewReader(msg), sig[:len(sig)-1]), &ErrVerifyFailed{})
			assert.ErrorAs(t, v.Verify(bytes.NewReader(msg), nil), &ErrVerifyFailed{})

			// A non-empty context is a different signature domain: refused.
			ctxSig, err := sk.Sign(nil, msg, &mldsa.Options{Context: "other-purpose"})
			require.NoError(t, err)
			assert.ErrorAs(t, v.Verify(bytes.NewReader(msg), ctxSig), &ErrVerifyFailed{})

			// A valid HashML-DSA (pre-hash, SHA-512) signature by the same
			// key over the same message is refused: only pure ML-DSA verifies.
			assert.ErrorAs(t, v.Verify(bytes.NewReader(msg), hashMLDSASign(t, sk, msg)), &ErrVerifyFailed{})

			// Key ids agree between signer and verifier and are the PEM hash.
			sid, err := s.KeyID()
			require.NoError(t, err)
			vid, err := v.KeyID()
			require.NoError(t, err)
			assert.Equal(t, sid, vid)
			pid, err := GeneratePublicKeyID(sk.PublicKey(), crypto.SHA256)
			require.NoError(t, err)
			assert.Equal(t, pid, vid)

			// The PEM round-trips into an equivalent verifier: the path a
			// policy's publickeys take (Policy.PublicKeyVerifiers).
			pemBytes, err := v.Bytes()
			require.NoError(t, err)
			pv, err := NewVerifierFromPEM(pemBytes)
			require.NoError(t, err)
			require.NoError(t, pv.Verify(bytes.NewReader(msg), sig))
			pvid, err := pv.KeyID()
			require.NoError(t, err)
			assert.Equal(t, vid, pvid)
		})
	}
}

// hashMLDSASign makes a HashML-DSA signature with SHA-512 and the empty
// context (FIPS 204 Algorithm 4): μ = SHAKE256(tr || 0x01 || 0x00 ||
// OID(SHA-512) || SHA-512(M), 64), tr = SHAKE256(pk, 64), signed as an
// external μ. crypto/mldsa has no HashML-DSA signer, so it is built here.
func hashMLDSASign(t *testing.T, sk *mldsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	sha512OID := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03}
	ph := sha512.Sum512(msg)
	tr := sha3.SumSHAKE256(sk.PublicKey().Bytes(), 64)
	h := sha3.NewSHAKE256()
	_, _ = h.Write(tr)
	_, _ = h.Write([]byte{0x01, 0x00})
	_, _ = h.Write(sha512OID)
	_, _ = h.Write(ph[:])
	mu := make([]byte, 64)
	_, _ = h.Read(mu)
	sig, err := sk.Sign(nil, mu, crypto.MLDSAMu)
	require.NoError(t, err)
	return sig
}

// A signature from one key never verifies under another, of the same or a
// different parameter set.
func TestMLDSACrossKeyRefused(t *testing.T) {
	skipWithoutMLDSA(t)
	msg := []byte("m")
	sk44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	sk65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	other44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	sig, err := NewMLDSASigner(sk44).Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	for name, pub := range map[string]*mldsa.PublicKey{"65": sk65.PublicKey(), "other44": other44.PublicKey()} {
		v, err := NewVerifier(pub)
		require.NoError(t, err)
		assert.ErrorAsf(t, v.Verify(bytes.NewReader(msg), sig), &ErrVerifyFailed{}, name)
	}
}

func TestMLDSAPrivateKeyPEMLoadsSigner(t *testing.T) {
	skipWithoutMLDSA(t)
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	require.NoError(t, err)
	s, err := NewSignerFromReader(bytes.NewReader(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	require.NoError(t, err)
	_, ok := s.(*MLDSASigner)
	require.True(t, ok, "got %T", s)
	cs, ok := s.(CryptoSignerProvider)
	require.True(t, ok)
	assert.True(t, sk.PublicKey().Equal(cs.CryptoSigner().Public()))
}

// IdentifyAlgorithm names each ML-DSA parameter set from a pure signature,
// refuses a HashML-DSA one, and records no verification.
func TestMLDSAIdentifyAlgorithm(t *testing.T) {
	skipWithoutMLDSA(t)
	msg := []byte("dsse pae bytes")
	for id, params := range mldsaParamSets {
		sk, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		sig, err := sk.Sign(nil, msg, nil)
		require.NoError(t, err)
		d := algorithmDelta(t, func() { assert.Equal(t, id, IdentifyAlgorithm(sk.PublicKey(), msg, sig)) })
		assert.Empty(t, d)
		assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(sk.PublicKey(), []byte("other"), sig))
		assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(sk.PublicKey(), msg, sig[:len(sig)-1]))
		assert.Equal(t, AlgorithmUnregistered, IdentifyAlgorithm(sk.PublicKey(), msg, hashMLDSASign(t, sk, msg)), "HashML-DSA is not a registry entry")
	}
}

func TestMLDSAAlgorithmMatchKey(t *testing.T) {
	skipWithoutMLDSA(t)
	for id, params := range mldsaParamSets {
		sk, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		for _, a := range Algorithms() {
			assert.Equalf(t, a.ID == id, a.MatchKey(sk.PublicKey()), "%s MatchKey(%s)", a.ID, id)
			assert.False(t, a.MatchKey(sk), "a private key is not a public key")
			assert.False(t, a.MatchKey((*mldsa.PublicKey)(nil)))
		}
		a, ok := LookupAlgorithm(id)
		require.True(t, ok)
		assert.Equal(t, FamilyMLDSA, a.Family)
		assert.True(t, a.QuantumSafe)
		assert.False(t, a.VerifyOnly)
		assert.Equal(t, crypto.Hash(0), a.Hash())
	}
	_, err := NewVerifier((*mldsa.PublicKey)(nil))
	assert.Error(t, err)
	_, err = NewSigner((*mldsa.PrivateKey)(nil))
	assert.Error(t, err)
}

// An ML-DSA leaf under an ML-DSA CA verifies through the x509 verifier, and
// the recorded algorithm is the leaf key's.
func TestMLDSACertificateChain(t *testing.T) {
	skipWithoutMLDSA(t)
	now := time.Now()
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mldsa root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.PublicKey(), rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	require.Equal(t, x509.MLDSA87, root.SignatureAlgorithm)

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "mldsa leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, leafKey.PublicKey(), rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	s, err := NewSigner(leafKey, SignWithCertificate(leaf), SignWithRoots([]*x509.Certificate{root}))
	require.NoError(t, err)
	msg := []byte("attestation")
	sig, err := s.Sign(bytes.NewReader(msg))
	require.NoError(t, err)

	v, err := NewVerifier(leaf, VerifyWithRoots([]*x509.Certificate{root}), VerifyWithTrustedTime(now))
	require.NoError(t, err)
	d := algorithmDelta(t, func() { require.NoError(t, v.Verify(bytes.NewReader(msg), sig)) })
	assert.Equal(t, map[string]int64{"inferred:ml-dsa-65": 1}, d)
	assert.ErrorAs(t, v.Verify(bytes.NewReader([]byte("x")), sig), &ErrVerifyFailed{})

	// The same leaf under a root that did not sign it is refused.
	otherKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	otherTmpl := *rootTmpl
	otherDER, err := x509.CreateCertificate(rand.Reader, &otherTmpl, &otherTmpl, &otherKey.PublicKey, otherKey)
	require.NoError(t, err)
	other, err := x509.ParseCertificate(otherDER)
	require.NoError(t, err)
	v2, err := NewVerifier(leaf, VerifyWithRoots([]*x509.Certificate{other}), VerifyWithTrustedTime(now))
	require.NoError(t, err)
	assert.Error(t, v2.Verify(bytes.NewReader(msg), sig))
}

// A policy key that declares an ML-DSA id verifies that parameter set's pure
// ML-DSA signatures, and the id must fit the key: ml-dsa-87 does not admit an
// ML-DSA-65 key, and a P-256 key does not admit ml-dsa-65.
func TestMLDSADeclaredAlgorithm(t *testing.T) {
	skipWithoutMLDSA(t)
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	msg := []byte("declared")
	sig, err := NewMLDSASigner(sk).Sign(bytes.NewReader(msg))
	require.NoError(t, err)

	v, err := NewVerifierForAlgorithm("ml-dsa-65", sk.PublicKey())
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))
	assert.ErrorAs(t, v.Verify(bytes.NewReader(msg), hashMLDSASign(t, sk, msg)), &ErrVerifyFailed{})

	keyPEM, err := PublicPemBytes(sk.PublicKey())
	require.NoError(t, err)
	pv, err := NewVerifierFromPEMForAlgorithm("ml-dsa-65", keyPEM)
	require.NoError(t, err)
	require.NoError(t, pv.Verify(bytes.NewReader(msg), sig))

	_, err = NewVerifierForAlgorithm("ml-dsa-87", sk.PublicKey())
	assert.Error(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = NewVerifierForAlgorithm("ml-dsa-65", &p256.PublicKey)
	assert.Error(t, err)
}
