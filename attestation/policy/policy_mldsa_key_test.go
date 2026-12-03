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

//go:build go1.27

package policy

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/stretchr/testify/require"
)

// A policy's publickeys accept an ML-DSA key (#24619): the verifier it builds
// verifies a DSSE envelope the key signed, and refuses one another ML-DSA key
// signed, at every parameter set.
func TestPublicKeyVerifiersAcceptMLDSAKey(t *testing.T) {
	if _, err := mldsa.GenerateKey(mldsa.MLDSA44()); err != nil {
		t.Skipf("ML-DSA unavailable in this FIPS module: %v", err)
	}
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			sk, err := mldsa.GenerateKey(params)
			require.NoError(t, err)
			pubPEM, err := cryptoutil.PublicPemBytes(sk.PublicKey())
			require.NoError(t, err)
			keyID, err := cryptoutil.GeneratePublicKeyID(sk.PublicKey(), crypto.SHA256)
			require.NoError(t, err)

			p := Policy{PublicKeys: map[string]PublicKey{keyID: {KeyID: keyID, Key: pubPEM}}}
			verifiers, err := p.PublicKeyVerifiers(nil)
			require.NoError(t, err)
			v := verifiers[keyID]
			require.NotNil(t, v)

			signer, err := cryptoutil.NewSigner(sk)
			require.NoError(t, err)
			env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader([]byte(`{"_type":"x"}`)), dsse.SignWithSigners(signer))
			require.NoError(t, err)
			checked, err := env.Verify(dsse.VerifyWithVerifiers(v))
			require.NoError(t, err)
			require.Len(t, checked, 1)
			gotID, err := checked[0].Verifier.KeyID()
			require.NoError(t, err)
			require.Equal(t, keyID, gotID)

			other, err := mldsa.GenerateKey(params)
			require.NoError(t, err)
			otherSigner, err := cryptoutil.NewSigner(other)
			require.NoError(t, err)
			forged, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader([]byte(`{"_type":"x"}`)), dsse.SignWithSigners(otherSigner))
			require.NoError(t, err)
			_, err = forged.Verify(dsse.VerifyWithVerifiers(v))
			require.Error(t, err)
		})
	}
}
