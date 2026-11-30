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

package policy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/stretchr/testify/require"
)

func schemedPEM(t *testing.T, pub crypto.PublicKey, headers map[string]string) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: headers, Bytes: der})
}

// schemeTestKMSRef is a KMS key ID whose provider is registered only so the ID
// reads as a KMS key; the embedded PEM is verified offline and the provider
// must never be built.
const schemeTestKMSRef = "fakekms-scheme-test:///alias/release"

func registerSchemeTestKMS(t *testing.T) {
	t.Helper()
	kms.AddProvider("fakekms-scheme-test://", fakeKMSOptions{}, func(context.Context, *kms.KMSSignerProvider) (cryptoutil.Signer, error) {
		t.Error("the KMS provider was built for a key with embedded PEM")
		return nil, errors.New("not used")
	})
}

func rsaSignatures(t *testing.T, key *rsa.PrivateKey, msg []byte) (pkcs1, pss []byte) {
	t.Helper()
	digest := sha256.Sum256(msg)
	pkcs1, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	pss, err = rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	require.NoError(t, err)
	return pkcs1, pss
}

// A KMS RSA key in PKCS#1 v1.5 mode (AWS RSASSA_PKCS1_V1_5_*, GCP
// RSA_SIGN_PKCS1_*, Azure RS256, Vault Transit pkcs1v15) embedded in a policy
// as PEM verified with RSASSA-PSS, so none of its signatures verified (#24606).
// The PEM's Signature-Scheme header names the padding; the verifier accepts
// that padding and only that padding, under the key's own ID and under a KMS
// URI key ID alike.
func TestPublicKeyVerifiersHonourSignatureSchemeHeader(t *testing.T) {
	registerSchemeTestKMS(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	msg := []byte("signed body")
	pkcs1Sig, pssSig := rsaSignatures(t, key, msg)

	keyID, err := cryptoutil.GeneratePublicKeyID(&key.PublicKey, crypto.SHA256)
	require.NoError(t, err)
	pkcs1PEM := schemedPEM(t, &key.PublicKey, map[string]string{cryptoutil.SignatureSchemeHeader: cryptoutil.SchemeRSAPKCS1v15})

	for name, id := range map[string]string{
		"hash key id": keyID,
		"kms key id":  schemeTestKMSRef,
	} {
		t.Run(name, func(t *testing.T) {
			p := Policy{PublicKeys: map[string]PublicKey{id: {KeyID: id, Key: pkcs1PEM}}}
			verifiers, err := p.PublicKeyVerifiers(nil)
			require.NoError(t, err)
			v := verifiers[id]
			require.NotNil(t, v)
			require.NoError(t, v.Verify(bytes.NewReader(msg), pkcs1Sig), "a PKCS#1 v1.5 key must verify its own signature")
			require.Error(t, v.Verify(bytes.NewReader(msg), pssSig), "a PKCS#1 v1.5 key must not also accept PSS")
		})
	}

	t.Run("no header stays PSS only", func(t *testing.T) {
		p := Policy{PublicKeys: map[string]PublicKey{keyID: {KeyID: keyID, Key: schemedPEM(t, &key.PublicKey, nil)}}}
		verifiers, err := p.PublicKeyVerifiers(nil)
		require.NoError(t, err)
		require.NoError(t, verifiers[keyID].Verify(bytes.NewReader(msg), pssSig))
		require.Error(t, verifiers[keyID].Verify(bytes.NewReader(msg), pkcs1Sig))
	})
}

// A scheme the verifier does not know, or an RSA scheme named on a key that is
// not RSA, is refused: a trust anchor's padding is never guessed.
func TestPublicKeyVerifiersRefuseUnknownSignatureScheme(t *testing.T) {
	registerSchemeTestKMS(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cases := map[string][]byte{
		"unknown scheme":       schemedPEM(t, &rsaKey.PublicKey, map[string]string{cryptoutil.SignatureSchemeHeader: "RSASSA-PKCS1-v1_5-SHA1"}),
		"empty scheme":         schemedPEM(t, &rsaKey.PublicKey, map[string]string{cryptoutil.SignatureSchemeHeader: ""}),
		"lower-case scheme":    schemedPEM(t, &rsaKey.PublicKey, map[string]string{cryptoutil.SignatureSchemeHeader: "rsassa-pkcs1-v1_5"}),
		"rsa scheme on ec key": schemedPEM(t, &ecKey.PublicKey, map[string]string{cryptoutil.SignatureSchemeHeader: cryptoutil.SchemeRSAPKCS1v15}),
		"explicit pss scheme":  schemedPEM(t, &rsaKey.PublicKey, map[string]string{cryptoutil.SignatureSchemeHeader: cryptoutil.SchemeRSAPSS}),
	}
	for name, pemBytes := range cases {
		t.Run(name, func(t *testing.T) {
			p := Policy{PublicKeys: map[string]PublicKey{schemeTestKMSRef: {KeyID: schemeTestKMSRef, Key: pemBytes}}}
			_, err := p.PublicKeyVerifiers(nil)
			require.ErrorContains(t, err, cryptoutil.SignatureSchemeHeader)
		})
	}
}
