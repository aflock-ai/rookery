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
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `cilock policy validate` accepts an ML-DSA public key (#24619), because
// `cilock verify` can now build a verifier from one.
func TestValidatePublicKeyMaterialAcceptsMLDSA(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Skipf("ML-DSA unavailable in this FIPS module: %v", err)
	}
	pemBytes, err := cryptoutil.PublicPemBytes(sk.PublicKey())
	require.NoError(t, err)
	raw := `{"expires": "2099-01-01T00:00:00Z",
		"publickeys": {"key-1": {"keyid": "key-1", "key": "` + base64.StdEncoding.EncodeToString(pemBytes) + `"}},
		"steps": {"build": {"name": "build",
			"functionaries": [{"type": "publickey", "publickeyid": "key-1"}],
			"attestations": [{"type": "https://aflock.ai/attestations/command-run/v0.1"}]}}}`
	res := ValidateRawPolicy(context.Background(), []byte(raw))
	assert.True(t, res.Valid, "errors: %v", res.Errors)
}
