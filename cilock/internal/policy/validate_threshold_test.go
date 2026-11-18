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
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateRawPolicy_StepThreshold(t *testing.T) {
	mk := func(threshold int) []byte {
		doc := policyDocument{
			Expires: "2030-01-01T00:00:00Z",
			Steps: map[string]policyStep{"build": {
				Name: "build",
				Functionaries: []functionary{
					{Type: "publickey", PublicKeyID: "key-1"},
					{Type: "publickey", PublicKeyID: "key-2"},
				},
				Attestations: []attestation{{Type: "https://aflock.ai/attestations/command-run/v0.1"}},
				Threshold:    threshold,
			}},
			PublicKeys: map[string]publicKeyEntry{
				"key-1": {KeyID: "key-1", Key: "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFdFJGVXRuR01rM1p1OTZ6ZkxEdGxrZzRRY0M3WQpCRWZnMlI3UGh1TXRzbTd3VGVPUVM2REJaM0VrVkdHdFVycU9GZVJCQk5IcFRjZkVPMjNQRGNYTXhRPT0KLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg=="},
				"key-2": {KeyID: "key-2", Key: "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFdFJGVXRuR01rM1p1OTZ6ZkxEdGxrZzRRY0M3WQpCRWZnMlI3UGh1TXRzbTd3VGVPUVM2REJaM0VrVkdHdFVycU9GZVJCQk5IcFRjZkVPMjNQRGNYTXhRPT0KLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg=="},
			},
		}
		data, err := json.Marshal(doc)
		require.NoError(t, err)
		return data
	}
	for _, ok := range []int{0, 1, 2} {
		r := ValidateRawPolicy(context.Background(), mk(ok))
		assert.True(t, r.Valid, "threshold %d: %v", ok, r.Errors)
	}
	for _, bad := range []int{-1, 3} {
		r := ValidateRawPolicy(context.Background(), mk(bad))
		assert.False(t, r.Valid, "threshold %d must be refused", bad)
		assert.True(t, strings.Contains(strings.Join(r.Errors, "\n"), "threshold"), "%v", r.Errors)
	}
}
