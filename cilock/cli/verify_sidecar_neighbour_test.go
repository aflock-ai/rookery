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

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A file next to the evidence that is named like a sidecar (<evidence>-*.json)
// but is not an envelope. What `cilock verify` does with it is part of the
// verifier's behaviour, and this change (no decode of a sidecar candidate that
// is itself passed with -a) must not move it:
//   - not passed explicitly: discovery drops it silently and the verify decides
//     on the evidence alone;
//   - passed explicitly: the explicit load refuses it, naming the file.
//
// These tests do not use anything added by the change, so they run on the
// parent commit as well: the same outcomes before and after is the claim.
func TestVerifyBehaviourWithAMalformedSidecarNeighbour(t *testing.T) {
	f := newOfflineVerifyFixture(t)
	const gitType = "https://aflock.ai/attestations/git/v0.1"
	evidencePath := f.collection(t, "evidence.dsse.json", "source", []string{gitType}, fmt.Sprintf(
		`{"name": "%s/commithash:%s", "digest": {"sha1": "%s"}}, {"name": "artifact", "digest": {"sha256": "%s"}}`,
		gitType, gitSHA1Hex, gitSHA1Hex, sha256Hex))
	policyPath := f.policy(t, "policy.dsse.json", map[string][]string{"source": {gitType}})
	broken := evidencePath + "-broken.json"
	require.NoError(t, os.WriteFile(broken, []byte("this is not json"), 0o600))
	subject := "sha1:" + gitSHA1Hex

	verdictOf := func(t *testing.T, stdout string) VerifyVerdict {
		t.Helper()
		var v VerifyVerdict
		require.NoError(t, json.Unmarshal([]byte(stdout), &v), "%s", stdout)
		return v
	}

	t.Run("not passed explicitly: dropped silently, the verify passes", func(t *testing.T) {
		stdout, stderr, err := f.verify(t, policyPath, "-a", evidencePath, "--subjects", subject)
		require.NoError(t, err, stderr)
		v := verdictOf(t, stdout)
		assert.True(t, v.Passed)
		assert.Equal(t, "source", v.Step)
		assert.NotContains(t, stderr, "broken", "a discarded candidate is not reported")
	})

	t.Run("passed explicitly: the explicit load refuses it", func(t *testing.T) {
		_, _, err := f.verify(t, policyPath, "-a", evidencePath, "-a", broken, "--subjects", subject)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to load attestation file")
		assert.True(t, strings.Contains(err.Error(), "broken") || strings.Contains(err.Error(), "envelope") || strings.Contains(err.Error(), "decode") || strings.Contains(err.Error(), "json") || strings.Contains(err.Error(), "invalid"),
			"the refusal says why: %v", err)
	})
}
