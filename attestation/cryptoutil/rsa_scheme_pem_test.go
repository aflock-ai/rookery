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

package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/require"
)

// A policy written from a PKCS#1 v1.5 verifier's Bytes() must load back as a
// PKCS#1 v1.5 verifier (#24606): Bytes() names the scheme in the PEM's
// Signature-Scheme header, and a PSS verifier's PEM carries no header, so it
// loads back as PSS exactly as before.
func TestRSAVerifierBytesRoundTripsItsScheme(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	data := []byte("round trip")
	digest, err := Digest(bytes.NewReader(data), crypto.SHA256)
	require.NoError(t, err)
	pkcs1Sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)
	require.NoError(t, err)
	pssSig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		opts           []RSAVerifierOption
		header         bool
		accept, refuse []byte
	}{
		"pkcs1v15": {opts: []RSAVerifierOption{WithPKCS1v15()}, header: true, accept: pkcs1Sig, refuse: pssSig},
		"pss":      {header: false, accept: pssSig, refuse: pkcs1Sig},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := NewRSAVerifierWithOptions(&priv.PublicKey, crypto.SHA256, tc.opts...).Bytes()
			require.NoError(t, err)
			block, _ := pem.Decode(raw)
			require.NotNil(t, block)
			scheme, named := block.Headers[SignatureSchemeHeader]
			require.Equal(t, tc.header, named)
			if tc.header {
				require.Equal(t, SchemeRSAPKCS1v15, scheme)
			}

			loaded, err := NewVerifierFromPEM(raw)
			require.NoError(t, err)
			require.NoError(t, loaded.Verify(bytes.NewReader(data), tc.accept))
			require.Error(t, loaded.Verify(bytes.NewReader(data), tc.refuse))

			// The header changes neither the key's ID nor what PEM readers parse.
			wantID, err := GeneratePublicKeyID(&priv.PublicKey, crypto.SHA256)
			require.NoError(t, err)
			gotID, err := loaded.KeyID()
			require.NoError(t, err)
			require.Equal(t, wantID, gotID)
			pub, err := UnmarshalPEMToPublicKey(raw)
			require.NoError(t, err)
			require.True(t, priv.PublicKey.Equal(pub))
		})
	}
}
