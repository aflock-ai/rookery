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

package gcp

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// TestKeyVersionVerifierMatchesSigningPadding is #24606: a PKCS#1 v1.5 key
// version got a PSS verifier, so its own signatures did not verify.
func TestKeyVersionVerifierMatchesSigningPadding(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for _, tc := range []struct {
		alg   kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		hash  crypto.Hash
		pkcs1 bool
	}{
		{kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256, crypto.SHA256, true},
		{kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_3072_SHA256, crypto.SHA256, true},
		{kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA256, crypto.SHA256, true},
		{kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA512, crypto.SHA512, true},
		{kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256, crypto.SHA256, false},
		{kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA512, crypto.SHA512, false},
	} {
		t.Run(tc.alg.String(), func(t *testing.T) {
			h, v, err := keyVersionVerifier(tc.alg, &priv.PublicKey)
			require.NoError(t, err)
			require.Equal(t, tc.hash, h)
			requireVerifiesOnly(t, v, priv, tc.hash, tc.pkcs1)
		})
	}
}

// signRSA signs msg the way the KMS does for the given padding: PSS with a
// hash-length salt, or PKCS#1 v1.5.
func signRSA(t *testing.T, priv *rsa.PrivateKey, h crypto.Hash, pkcs1 bool, msg []byte) []byte {
	t.Helper()
	d := h.New()
	d.Write(msg)
	var sig []byte
	var err error
	if pkcs1 {
		sig, err = rsa.SignPKCS1v15(rand.Reader, priv, h, d.Sum(nil))
	} else {
		sig, err = rsa.SignPSS(rand.Reader, priv, h, d.Sum(nil), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	require.NoError(t, err)
	return sig
}

// requireVerifiesOnly checks v accepts a signature in the padding the key
// signs with and refuses the other padding: one key, one scheme.
func requireVerifiesOnly(t *testing.T, v cryptoutil.Verifier, priv *rsa.PrivateKey, h crypto.Hash, pkcs1 bool) {
	t.Helper()
	msg := []byte("attestation payload")
	require.NoError(t, v.Verify(bytes.NewReader(msg), signRSA(t, priv, h, pkcs1, msg)), "a signature in the padding the KMS signs with must verify")
	require.Error(t, v.Verify(bytes.NewReader(msg), signRSA(t, priv, h, !pkcs1, msg)), "a signature in the other padding must be refused")
}
