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

package azure

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/require"
)

// TestRSAKeyBundleVerifierMatchesSigningPadding is #24606: Key Vault signs an
// RSA key RS256 (PKCS#1 v1.5), but Verifier() was PSS-only.
func TestRSAKeyBundleVerifierMatchesSigningPadding(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	k := &keyBundle{PublicKey: &priv.PublicKey}
	require.Equal(t, azkeys.SignatureAlgorithmRS256, k.SigningAlgorithm())

	v, err := k.Verifier()
	require.NoError(t, err)

	msg := []byte("attestation payload")
	d := crypto.SHA256.New()
	d.Write(msg)
	pkcs1, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, d.Sum(nil))
	require.NoError(t, err)
	pss, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, d.Sum(nil), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	require.NoError(t, err)

	require.NoError(t, v.Verify(bytes.NewReader(msg), pkcs1), "an RS256 signature must verify")
	require.Error(t, v.Verify(bytes.NewReader(msg), pss), "a PSS signature must be refused: one key, one scheme")
}
