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

package aws

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/require"
)

// TestCMKVerifierMatchesSigningPadding is #24606: a key whose signing
// algorithm is PKCS#1 v1.5 got a PSS-only local verifier.
func TestCMKVerifierMatchesSigningPadding(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for _, tc := range []struct {
		alg   types.SigningAlgorithmSpec
		hash  crypto.Hash
		pkcs1 bool
	}{
		{types.SigningAlgorithmSpecRsassaPkcs1V15Sha256, crypto.SHA256, true},
		{types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, crypto.SHA512, true},
		{types.SigningAlgorithmSpecRsassaPssSha256, crypto.SHA256, false},
		{types.SigningAlgorithmSpecRsassaPssSha384, crypto.SHA384, false},
	} {
		alg, h, pkcs1 := tc.alg, tc.hash, tc.pkcs1
		t.Run(string(alg), func(t *testing.T) {
			c := &cmk{
				KeyMetadata: &types.KeyMetadata{SigningAlgorithms: []types.SigningAlgorithmSpec{alg}},
				PublicKey:   &priv.PublicKey,
			}
			chosen, err := c.signingAlgorithm()
			require.NoError(t, err)
			require.Equal(t, alg, chosen)
			v, err := c.verifier(chosen)
			require.NoError(t, err)

			msg := []byte("attestation payload")
			d := h.New()
			d.Write(msg)
			sigPKCS1, err := rsa.SignPKCS1v15(rand.Reader, priv, h, d.Sum(nil))
			require.NoError(t, err)
			sigPSS, err := rsa.SignPSS(rand.Reader, priv, h, d.Sum(nil), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
			require.NoError(t, err)
			good, other := sigPSS, sigPKCS1
			if pkcs1 {
				good, other = sigPKCS1, sigPSS
			}
			require.NoError(t, v.Verify(bytes.NewReader(msg), good), "a signature in the padding the key signs with must verify")
			require.Error(t, v.Verify(bytes.NewReader(msg), other), "a signature in the other padding must be refused")
		})
	}
}

// TestSigningAlgorithmIsExplicit: the algorithm no longer depends on the
// order KMS lists them in (it was SigningAlgorithms[0]).
func TestSigningAlgorithmIsExplicit(t *testing.T) {
	// The order DescribeKey lists an RSA key's algorithms in.
	rsaAlgs := []types.SigningAlgorithmSpec{
		types.SigningAlgorithmSpecRsassaPkcs1V15Sha256, types.SigningAlgorithmSpecRsassaPkcs1V15Sha384, types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
		types.SigningAlgorithmSpecRsassaPssSha256, types.SigningAlgorithmSpecRsassaPssSha384, types.SigningAlgorithmSpecRsassaPssSha512,
	}
	reversed := []types.SigningAlgorithmSpec{}
	for i := len(rsaAlgs) - 1; i >= 0; i-- {
		reversed = append(reversed, rsaAlgs[i])
	}

	for _, tc := range []struct {
		name string
		algs []types.SigningAlgorithmSpec
		want types.SigningAlgorithmSpec
	}{
		// Upgrade: an RSA key keeps SigningAlgorithms[0], the algorithm the old
		// code signed with, whatever hash is configured, so its existing
		// signatures still verify.
		{"rsa keeps the historical algorithm", rsaAlgs, rsaAlgs[0]},
		{"rsa order does not matter", reversed, types.SigningAlgorithmSpecRsassaPkcs1V15Sha256},
		{"pss-only key gets pss", []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecRsassaPssSha384, types.SigningAlgorithmSpecRsassaPssSha256}, types.SigningAlgorithmSpecRsassaPssSha256},
		{"p384 key", []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecEcdsaSha384}, types.SigningAlgorithmSpecEcdsaSha384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &cmk{KeyMetadata: &types.KeyMetadata{SigningAlgorithms: tc.algs}}
			got, err := c.signingAlgorithm()
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	_, err := (&cmk{KeyMetadata: &types.KeyMetadata{SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecSm2dsa}}}).signingAlgorithm()
	require.Error(t, err, "a key offering no supported algorithm is refused, not guessed")
}
