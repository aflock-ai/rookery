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

package alpsevidence

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// malformedSessionIDs is the value space the session check must refuse: every
// shape a path join, a log line or a reader could misuse, and every near-miss
// of the canonical form. The value is agent-writable (any process can export
// it), and it is signed into the predicate.
var malformedSessionIDs = map[string]string{
	"parent dir":       "../",
	"deep traversal":   "../../..",
	"absolute path":    "/etc/passwd",
	"embedded NUL":     "6f1c0f5e-6a1a-4a63-9f1e-2f2a4a0b1c33\x00x",
	"uppercase":        "6F1C0F5E-6A1A-4A63-9F1E-2F2A4A0B1C33",
	"suffix":           "6f1c0f5e-6a1a-4a63-9f1e-2f2a4a0b1c33.jsonl",
	"prefix":           "x6f1c0f5e-6a1a-4a63-9f1e-2f2a4a0b1c33",
	"braced":           "{6f1c0f5e-6a1a-4a63-9f1e-2f2a4a0b1c33}",
	"no hyphens":       "6f1c0f5e6a1a4a639f1e2f2a4a0b1c33",
	"trailing newline": "6f1c0f5e-6a1a-4a63-9f1e-2f2a4a0b1c33\n",
	"over-long":        strings.Repeat("6f1c0f5e-6a1a-4a63-9f1e-2f2a4a0b1c33", 100),
	"prose":            "APPROVED BY SECURITY",
	"non-hex":          "6f1c0f5e-6a1a-4a63-9f1e-2f2a4a0b1c3g",
}

const canonicalSessionID = "6f1c0f5e-6a1a-4a63-9f1e-2f2a4a0b1c33"

// R3.1 (docs/design/alps-evidence-observed-model-mix.md): a session id is
// recorded only as a canonical lowercase UUID. Anything else is not recorded,
// and the warning that says so does not echo the value. Both places the
// provider reads the variable are covered: a detected walk and the detached
// environment claim.
func TestEveryMalformedSessionIDIsNeitherRecordedNorEchoed(t *testing.T) {
	for name, bad := range malformedSessionIDs {
		t.Run("detected/"+name, func(t *testing.T) {
			src := claudeCodeMacOSDaemonChain()
			src.procs[pidCilock].Env["CLAUDE_CODE_SESSION_ID"] = bad
			got := detect(t, src, pidCilock)
			require.Equal(t, StatusDetected, got.Status, "fixture premise")
			assert.Nil(t, got.Inspection.Session)
			assert.Contains(t, got.Inspection.Warnings, malformedSessionWarning)
			body, err := json.Marshal(got.Inspection)
			require.NoError(t, err)
			assertNotEchoed(t, []string{string(body)}, bad)
		})
		t.Run("environment-claim/"+name, func(t *testing.T) {
			withHomeDir(t, t.TempDir())
			a := attestFixture(t, detachedMint(withEnv(detachedClaudeEnv, map[string]string{"CLAUDE_CODE_SESSION_ID": bad})), detachedCilock)
			assert.Nil(t, a.Session)
			assert.Contains(t, a.Warnings, malformedSessionWarning)
			body, err := json.Marshal(a)
			require.NoError(t, err)
			assertNotEchoed(t, []string{string(body)}, bad)
		})
	}
}

// The canonical form still records, on both paths.
func TestACanonicalSessionIDIsRecordedOnBothPaths(t *testing.T) {
	got := detect(t, claudeCodeMacOSDaemonChain(), pidCilock)
	require.NotNil(t, got.Inspection.Session)
	assert.Equal(t, canonicalSessionID, got.Inspection.Session.Value)
	assert.NotContains(t, got.Inspection.Warnings, malformedSessionWarning)

	withHomeDir(t, t.TempDir())
	a := attestFixture(t, detachedMint(detachedClaudeEnv), detachedCilock)
	require.NotNil(t, a.Session)
	assert.Equal(t, canonicalSessionID, a.Session.Value)
	assert.NotContains(t, a.Warnings, malformedSessionWarning)
}

// assertNotEchoed fails when a distinctive piece of the refused value appears
// in any of the strings. Short values ("../") are checked whole.
func assertNotEchoed(t *testing.T, outs []string, bad string) {
	t.Helper()
	probe := bad
	if len(probe) > 24 {
		probe = probe[:24]
	}
	for _, s := range outs {
		if strings.Contains(s, probe) {
			t.Errorf("refused session value %q reached the output: %q", probe, s)
		}
	}
}
