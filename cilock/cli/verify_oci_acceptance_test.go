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

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVerifyOCIAcceptance runs the #10647 verify acceptance rows against the
// in-process registry, once with the OCI referrers API and once without it
// (the registry an old Artifactory looks like). `attach` picks its route the
// way a user's would (`--to auto`), so each mode exercises the route a user
// gets there. docs/design/cilock-oci-attach.md section 11 records the result.
func TestVerifyOCIAcceptance(t *testing.T) {
	const gitType = "https://aflock.ai/attestations/git/v0.1"
	imageSubject := func(hex string) string {
		return fmt.Sprintf(`{"name": "oci-image", "digest": {"sha256": %q}}`, hex)
	}

	for _, referrers := range []bool{true, false} {
		t.Run(fmt.Sprintf("referrers=%t", referrers), func(t *testing.T) {
			f := newOfflineVerifyFixture(t)
			policyPath := f.policy(t, "policy.dsse.json", map[string][]string{"build": {gitType}})
			// The route auto picks: the referrers API where the registry
			// serves it, else the cosign sha256-<hex>.att tag.
			route := "cosign-att"
			if referrers {
				route = "referrers"
			}
			attach := func(t *testing.T, ref, envelope string) {
				t.Helper()
				stdout, stderr, err := executeCmdOutput("attach", ref, "--envelope", envelope)
				require.NoError(t, err, "%s", stderr)
				require.Contains(t, stdout, "via "+route+" (", "attach must take the %s route", route)
			}
			refused := func(t *testing.T, ref string) error {
				t.Helper()
				stdout, stderr, err := f.verify(t, policyPath, "--oci", ref)
				require.Error(t, err, "verify must refuse; stderr:\n%s", stderr)
				assert.NotContains(t, stderr, "Verification succeeded")
				if stdout != "" {
					var verdict VerifyVerdict
					require.NoError(t, json.Unmarshal([]byte(stdout), &verdict), "%s", stdout)
					assert.False(t, verdict.Passed)
				}
				return err
			}

			t.Run("passes with the right key and policy", func(t *testing.T) {
				ref, h := pushTestImage(t, referrers)
				attach(t, ref, f.collection(t, "bound.dsse.json", "build", []string{gitType}, imageSubject(h.Hex)))
				stdout, stderr, err := f.verify(t, policyPath, "--oci", ref)
				require.NoError(t, err, "%s", stderr)
				var verdict VerifyVerdict
				require.NoError(t, json.Unmarshal([]byte(stdout), &verdict), "%s", stdout)
				assert.True(t, verdict.Passed)
			})

			t.Run("fails for the wrong key", func(t *testing.T) {
				ref, h := pushTestImage(t, referrers)
				other := newOfflineVerifyFixture(t)
				attach(t, ref, other.collection(t, "untrusted.dsse.json", "build", []string{gitType}, imageSubject(h.Hex)))
				refused(t, ref)
			})

			t.Run("fails for a tampered envelope", func(t *testing.T) {
				ref, h := pushTestImage(t, referrers)
				path := f.collection(t, "tampered.dsse.json", "build", []string{gitType}, imageSubject(h.Hex))
				raw, err := os.ReadFile(path)
				require.NoError(t, err)
				var env dsse.Envelope
				require.NoError(t, json.Unmarshal(raw, &env))
				// Same subject, so attach still admits it; the signature no
				// longer covers the payload.
				env.Payload = []byte(strings.Replace(string(env.Payload), `"commithashverified": true`, `"commithashverified": false`, 1))
				require.Contains(t, string(env.Payload), `"commithashverified": false`)
				raw, err = json.Marshal(env)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(path, raw, 0o600))
				attach(t, ref, path)
				refused(t, ref)
			})

			t.Run("refuses at attach an envelope about another image", func(t *testing.T) {
				ref, _ := pushTestImage(t, referrers)
				err := executeCmd("attach", ref, "--envelope",
					f.collection(t, "other.dsse.json", "build", []string{gitType}, imageSubject(strings.Repeat("d", 64))))
				require.Error(t, err)
			})

			t.Run("fails with no referrers", func(t *testing.T) {
				ref, _ := pushTestImage(t, referrers)
				err := refused(t, ref)
				assert.Contains(t, err.Error(), "no attached attestations")
			})
		})
	}
}
