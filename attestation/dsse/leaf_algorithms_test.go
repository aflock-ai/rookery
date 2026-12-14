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

package dsse

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/stretchr/testify/require"
)

// A root's leaf algorithms reach the certificate path of Envelope.Verify, on
// the no-timestamp path the fallback opens. The leaf is RSA and rookery's
// signer signs RSA-PSS over SHA-256.
func TestVerifyWithLeafAlgorithms(t *testing.T) {
	root, rootPriv, err := createRoot()
	require.NoError(t, err)
	other, _, err := createRoot()
	require.NoError(t, err)
	intermediate, intermediatePriv, err := createIntermediate(root, rootPriv)
	require.NoError(t, err)
	leaf, leafPriv, err := createLeaf(intermediate, intermediatePriv)
	require.NoError(t, err)
	signer, err := cryptoutil.NewSigner(leafPriv, cryptoutil.SignWithCertificate(leaf))
	require.NoError(t, err)
	env, err := Sign("test", bytes.NewReader([]byte("signed by a leaf")), SignWithSigners(signer))
	require.NoError(t, err)

	verify := func(declare ...VerificationOption) error {
		opts := append([]VerificationOption{
			VerifyWithRoots(root, other),
			VerifyWithIntermediates(intermediate),
			VerifyWithCurrentTimeFallback(),
		}, declare...)
		_, err := env.Verify(opts...)
		return err
	}
	declare := func(r *x509.Certificate, ids ...string) VerificationOption {
		return VerifyWithLeafAlgorithms(r, ids...)
	}

	require.NoError(t, verify())
	require.NoError(t, verify(declare(root, "rsa-pss-sha256")))
	require.NoError(t, verify(declare(other, "ecdsa-p384-sha384")), "a root the leaf does not chain to does not apply")
	require.Error(t, verify(declare(root, "rsa-pkcs1-sha256")), "PKCS#1 v1.5 declared, PSS signed")
	require.Error(t, verify(declare(root, "rsa-pss-sha384")), "SHA-384 declared, SHA-256 signed")
	require.Error(t, verify(declare(root, "ecdsa-p384-sha384")), "an RSA leaf fits no ECDSA id")
	require.Error(t, verify(declare(root, "rsa-pss-sha256", "rsa-pss-sha384")), "an RSA key fits both: undecided")

	// The timestamped path, which policyverify and judge-api take, reads the
	// same declarations.
	tsa := timestamp.FakeTimestamper{T: time.Now()}
	stamped, err := Sign("test", bytes.NewReader([]byte("signed by a leaf")), SignWithSigners(signer), SignWithTimestampers(tsa))
	require.NoError(t, err)
	verifyStamped := func(declare ...VerificationOption) error {
		opts := append([]VerificationOption{
			VerifyWithRoots(root, other),
			VerifyWithIntermediates(intermediate),
			VerifyWithTimestampVerifiers(tsa),
		}, declare...)
		_, err := stamped.Verify(opts...)
		return err
	}
	require.NoError(t, verifyStamped())
	require.NoError(t, verifyStamped(declare(root, "rsa-pss-sha256")))
	require.Error(t, verifyStamped(declare(root, "rsa-pkcs1-sha256")), "PKCS#1 v1.5 declared, PSS signed")
	require.Error(t, verifyStamped(declare(root, "ecdsa-p384-sha384")), "an RSA leaf fits no ECDSA id")
}
