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
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/pemutil"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"
)

// mldsaKeyWithExpandedKeyPEM is the PKCS#8 shape OpenSSL writes by default:
// the private key holds both the seed and the expanded key (RFC 9881, the
// "both" choice). crypto/x509 reads only seed-only keys.
func mldsaKeyWithExpandedKeyPEM(t *testing.T) []byte {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	inner, err := asn1.Marshal(struct {
		Seed     []byte
		Expanded []byte
	}{Seed: sk.Bytes(), Expanded: make([]byte, 4032)})
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{Algorithm: pkix.AlgorithmIdentifier{Algorithm: mldsaOIDs[1]}, PrivateKey: inner})
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// A key in OpenSSL's default format is refused with Go's reason, which names
// the seed-only conversion, and stays an ErrUnsupportedPEM. Both parse paths
// that can reach it are covered: no passphrase, and a passphrase given for a
// block that is not encrypted.
func TestMLDSAExpandedKeyErrorNamesSeedOnly(t *testing.T) {
	skipWithoutMLDSA(t)
	keyPEM := mldsaKeyWithExpandedKeyPEM(t)
	block, _ := pem.Decode(keyPEM)
	require.NotNil(t, block)

	_, noPassErr := TryParseKeyFromReader(bytes.NewReader(keyPEM))
	_, passErr := TryParsePEMBlockWithPassword(block, []byte("unused"))
	_, signerErr := NewSignerFromReader(bytes.NewReader(keyPEM))

	for name, err := range map[string]error{"no passphrase": noPassErr, "passphrase": passErr, "signer": signerErr} {
		require.Error(t, err, name)
		assert.True(t, errors.As(err, &ErrUnsupportedPEM{}), "%s: %v", name, err)
		assert.Contains(t, err.Error(), "unsupported pem type: PRIVATE KEY", name)
		assert.Contains(t, err.Error(), "seed-only", name)
	}
}

// A block that is not PKCS#8 keeps the old message, with no parser detail.
func TestUnsupportedPEMErrorOnlyAddsReasonForPKCS8(t *testing.T) {
	_, err := TryParseKeyFromReader(bytes.NewReader(pem.EncodeToMemory(&pem.Block{Type: "WEIRD TYPE", Bytes: []byte{1, 2, 3}})))
	require.Error(t, err)
	assert.Equal(t, "unsupported pem type: WEIRD TYPE", err.Error())
}

func encryptedMLDSAKeyPEM(t *testing.T, params mldsa.Parameters, password []byte) (*mldsa.PrivateKey, []byte) {
	t.Helper()
	sk, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	require.NoError(t, err)
	block, err := pemutil.EncryptPKCS8PrivateKey(rand.Reader, der, password, x509.PEMCipherAES256)
	require.NoError(t, err)
	return sk, pem.EncodeToMemory(block)
}

// A passphrase-protected PKCS#8 ML-DSA key loads with the right passphrase
// and signs; the wrong passphrase or none at all is refused.
func TestMLDSAEncryptedPKCS8Key(t *testing.T) {
	skipWithoutMLDSA(t)
	password := []byte("s3cret-pass")
	for id, params := range mldsaParamSets {
		t.Run(id, func(t *testing.T) {
			sk, keyPEM := encryptedMLDSAKeyPEM(t, params, password)

			parsed, err := TryParseKeyFromReaderWithPassword(bytes.NewReader(keyPEM), password)
			require.NoError(t, err)
			got, ok := parsed.(*mldsa.PrivateKey)
			require.True(t, ok, "got %T", parsed)
			assert.True(t, sk.Equal(got))

			s, err := NewSigner(got)
			require.NoError(t, err)
			msg := []byte("encrypted key round trip")
			sig, err := s.Sign(bytes.NewReader(msg))
			require.NoError(t, err)
			v, err := s.Verifier()
			require.NoError(t, err)
			require.NoError(t, v.Verify(bytes.NewReader(msg), sig))

			_, err = TryParseKeyFromReaderWithPassword(bytes.NewReader(keyPEM), []byte("wrong"))
			assert.Error(t, err)
			_, err = TryParseKeyFromReader(bytes.NewReader(keyPEM))
			assert.Error(t, err)
		})
	}
}

// cosignEncryptedKeyPEM wraps an ML-DSA key the way cosign and sigstore's
// cryptoutils do: PKCS#8 sealed with nacl/secretbox under an scrypt key, in a
// JSON envelope, in a PEM block of the given type.
func cosignEncryptedKeyPEM(t *testing.T, pemType string, sk *mldsa.PrivateKey, password []byte) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	require.NoError(t, err)
	salt := make([]byte, 32)
	var nonce [24]byte
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce[:])
	const n, r, p = 32768, 8, 1
	k, err := scrypt.Key(password, salt, n, r, p, 32)
	require.NoError(t, err)
	var key [32]byte
	copy(key[:], k)
	body, err := json.Marshal(map[string]any{
		"kdf":        map[string]any{"name": "scrypt", "params": map[string]int{"N": n, "r": r, "p": p}, "salt": salt},
		"cipher":     map[string]any{"name": "nacl/secretbox", "nonce": nonce[:]},
		"ciphertext": secretbox.Seal(nil, der, &nonce, &key),
	})
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: body})
}

// cosign 2.x and sigstore's cryptoutils write "ENCRYPTED SIGSTORE PRIVATE KEY";
// older cosign wrote "ENCRYPTED COSIGN PRIVATE KEY" around the same envelope.
// Either loads an ML-DSA key with the right passphrase and signs; a wrong
// passphrase is x509.IncorrectPasswordError, and no passphrase is refused.
func TestMLDSACosignEncryptedKey(t *testing.T) {
	skipWithoutMLDSA(t)
	password := []byte("s3cret-pass")
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	for _, pemType := range []string{"ENCRYPTED SIGSTORE PRIVATE KEY", "ENCRYPTED COSIGN PRIVATE KEY"} {
		t.Run(pemType, func(t *testing.T) {
			keyPEM := cosignEncryptedKeyPEM(t, pemType, sk, password)

			parsed, err := TryParseKeyFromReaderWithPassword(bytes.NewReader(keyPEM), password)
			require.NoError(t, err)
			got, ok := parsed.(*mldsa.PrivateKey)
			require.True(t, ok, "got %T", parsed)
			assert.True(t, sk.Equal(got))

			s, err := NewSigner(got)
			require.NoError(t, err)
			msg := []byte("cosign key round trip")
			sig, err := s.Sign(bytes.NewReader(msg))
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(sk.PublicKey(), msg, sig, nil))

			_, err = TryParseKeyFromReaderWithPassword(bytes.NewReader(keyPEM), []byte("wrong"))
			assert.ErrorIs(t, err, x509.IncorrectPasswordError)
			_, err = TryParseKeyFromReader(bytes.NewReader(keyPEM))
			assert.Error(t, err)
		})
	}
}
