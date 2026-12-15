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

package policyverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/require"
)

// The attestor checks every collection under the leaf algorithms the policy
// root declares (#24617, #25819): a P-256 leaf that signed SHA-256 verifies
// under a root that declares nothing or ecdsa-p256-sha256, and not under one
// declaring only ecdsa-p384-sha384 or ed25519. Dropping
// policy.LeafAlgorithmOptions from collectionVerificationOptions verifies the
// last two.
func TestCollectionVerificationHoldsLeavesToTheRootsDeclaredAlgorithms(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "leaf-alg root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "builder"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	signer, err := cryptoutil.NewSigner(leafKey, cryptoutil.SignWithCertificate(leaf), cryptoutil.SignWithRoots([]*x509.Certificate{root}))
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader([]byte(`{}`)), dsse.SignWithSigners(signer))
	require.NoError(t, err)

	verify := func(leafAlgorithms ...string) error {
		t.Helper()
		pol := policy.Policy{Roots: map[string]policy.Root{"r": {
			Certificate:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}),
			LeafAlgorithms: leafAlgorithms,
		}}}
		bundles, err := pol.TrustBundles()
		require.NoError(t, err)
		// No timestamp authority here; the wall clock stands in for one.
		opts := append(collectionVerificationOptions(nil, bundles, nil), dsse.VerifyWithCurrentTimeFallback())
		_, err = env.Verify(opts...)
		return err
	}

	require.NoError(t, verify(), "a root that declares nothing infers the scheme from the key")
	require.NoError(t, verify("ecdsa-p256-sha256"), "the declared scheme is the one the leaf signed")
	require.Error(t, verify("ecdsa-p384-sha384"), "no declared id fits the P-256 leaf")
	require.Error(t, verify("ed25519"), "no declared id fits the P-256 leaf")
}
