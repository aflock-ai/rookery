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
	"regexp"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/phasetrace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The phase trace (CILOCK_PAGEFAULT_DEBUG=phases) is a measurement aid: the
// stages of `cilock verify` print memory and wall lines, and the verdict, the
// error and what verify reports are the same with it off or on, for a pass and
// for a refusal. Off, nothing is written.
func TestVerifyPhaseTraceChangesNothingButItsOwnOutput(t *testing.T) {
	f := newOfflineVerifyFixture(t)
	const gitType = "https://aflock.ai/attestations/git/v0.1"
	evidencePath := f.collection(t, "evidence.dsse.json", "source", []string{gitType}, fmt.Sprintf(
		`{"name": "%s/commithash:%s", "digest": {"sha1": "%s"}}, {"name": "artifact", "digest": {"sha256": "%s"}}`,
		gitType, gitSHA1Hex, gitSHA1Hex, sha256Hex))
	policyPath := f.policy(t, "policy.dsse.json", map[string][]string{"source": {gitType}})

	// Durations print both as a value with a unit (2ms) and as a number after a
	// key (duration_ms=2): a slow worker moves either, and neither is the verdict.
	timing := regexp.MustCompile(`duration_ms=[0-9]+|[0-9.]+(µs|ms|s)\b`)
	run := func(enabled bool, subject string) (verdict VerifyVerdict, stderr string, errText, trace string) {
		lines, restore := phasetrace.Capture(enabled)
		defer restore()
		stdout, stderr, err := f.verify(t, policyPath, "-a", evidencePath, "--subjects", subject)
		require.NoError(t, json.Unmarshal([]byte(stdout), &verdict), "%s", stdout)
		if err != nil {
			errText = err.Error()
		}
		return verdict, timing.ReplaceAllString(stderr, "T"), errText, lines()
	}

	for name, subject := range map[string]string{
		"a verify that passes":  "sha1:" + gitSHA1Hex,
		"a verify that refuses": "sha1:" + strings.Repeat("a", 40),
	} {
		t.Run(name, func(t *testing.T) {
			offVerdict, offStderr, offErr, offTrace := run(false, subject)
			onVerdict, onStderr, onErr, onTrace := run(true, subject)

			assert.Equal(t, offVerdict, onVerdict, "the verdict changed with the trace on")
			assert.Equal(t, offErr, onErr, "the error changed with the trace on")
			assert.Equal(t, offStderr, onStderr, "what verify reports changed with the trace on")
			assert.Empty(t, offTrace, "phase lines were written with the trace off")

			for _, stage := range []string{
				"verify setup (trust, boundary evidence, policy load)",
				"verify subject digests",
				"verify load evidence envelopes",
				"verify index manifests and expand subjects",
				"verify workflow.Verify (policy signature, search, every step)",
				"verify artifact binding",
				"verify output bundle, VSA, report",
			} {
				assert.Contains(t, onTrace, "begin "+stage+" |", "no begin line for %q", stage)
				assert.Contains(t, onTrace, "end "+stage+" |", "no end line for %q", stage)
			}
		})
	}
}
