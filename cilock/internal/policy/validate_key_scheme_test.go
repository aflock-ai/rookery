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
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A PEM's Signature-Scheme header names the padding cilock verify uses
// (#24606), so validate builds the key the same way: a PKCS#1 v1.5 RSA key is
// valid, and a scheme verify would refuse is refused here too.
func TestValidatePublicKeyMaterialHonoursSignatureScheme(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	cases := map[string]struct {
		scheme string
		valid  bool
	}{
		"pkcs1v15":       {cryptoutil.SchemeRSAPKCS1v15, true},
		"unknown scheme": {"RSASSA-PKCS1-v1_5-SHA1", false},
		"explicit pss":   {cryptoutil.SchemeRSAPSS, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			headers := map[string]string{cryptoutil.SignatureSchemeHeader: c.scheme}
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: headers, Bytes: der})
			raw := `{"expires": "2099-01-01T00:00:00Z",
				"publickeys": {"key-1": {"keyid": "key-1", "key": "` + base64.StdEncoding.EncodeToString(pemBytes) + `"}},
				"steps": {"build": {"name": "build",
					"functionaries": [{"type": "publickey", "publickeyid": "key-1"}],
					"attestations": [{"type": "https://aflock.ai/attestations/command-run/v0.1"}]}}}`
			res := ValidateRawPolicy(context.Background(), []byte(raw))
			assert.Equal(t, c.valid, res.Valid, "errors: %v", res.Errors)
		})
	}
}

// A declared algorithm is checked as cilock verify loads it (#24617): one the
// key fits is valid; an unregistered id, a key it does not fit, or a header
// naming other padding is refused here too.
func TestValidatePublicKeyMaterialChecksDeclaredAlgorithm(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	plain := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{cryptoutil.SignatureSchemeHeader: cryptoutil.SchemeRSAPKCS1v15}, Bytes: der})
	cases := map[string]struct {
		pem   []byte
		alg   string
		valid bool
	}{
		"pss":                {plain, "rsa-pss-sha256", true},
		"pkcs1 with header":  {pkcs1, "rsa-pkcs1-sha256", true},
		"pkcs1 header, pss":  {pkcs1, "rsa-pss-sha256", false},
		"rsa declared ecdsa": {plain, "ecdsa-p256-sha256", false},
		"unregistered":       {plain, "rsa-pss-sha1", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			raw := `{"expires": "2099-01-01T00:00:00Z",
				"publickeys": {"key-1": {"keyid": "key-1", "algorithm": "` + c.alg + `", "key": "` + base64.StdEncoding.EncodeToString(c.pem) + `"}},
				"steps": {"build": {"name": "build",
					"functionaries": [{"type": "publickey", "publickeyid": "key-1"}],
					"attestations": [{"type": "https://aflock.ai/attestations/command-run/v0.1"}]}}}`
			res := ValidateRawPolicy(context.Background(), []byte(raw))
			assert.Equal(t, c.valid, res.Valid, "errors: %v", res.Errors)
		})
	}
}
