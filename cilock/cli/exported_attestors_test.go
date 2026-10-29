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
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/exportedtypes"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testifysec/judge#15933: an attestor that exports writes its statement to
// its own envelope, never into the step's collection, so a step that lists
// its type can never be satisfied. The real registry read is tested in
// internal/exportedtypes and against the shipped binary in cmd/cilock; here
// the plugins stay out of this test binary, whose registry the CLI surface
// snapshots are taken from.

const (
	structuredDataType = "https://aflock.ai/attestations/structured-data/v0.1"
	spdxType           = "https://spdx.dev/Document"
)

func withExportedTypes(t *testing.T) {
	t.Helper()
	prev := exportedAttestorTypes
	exportedAttestorTypes = func() map[string]exportedtypes.Kind {
		return map[string]exportedtypes.Kind{structuredDataType: exportedtypes.Always, spdxType: exportedtypes.May}
	}
	t.Cleanup(func() { exportedAttestorTypes = prev })
}

func TestExportedStepAttestationsNamesTheStepAndType(t *testing.T) {
	withExportedTypes(t)
	policyJSON := fmt.Sprintf(`{"steps": {
		"kratos": {"attestations": [{"type": %q}, {"type": %q}]},
		"build": {"attestations": [{"type": %q}, {"type": %q}]}
	}}`, commandrun.Type, structuredDataType, commandrun.Type, spdxType)
	got := exportedStepAttestations([]byte(policyJSON))
	assert.Equal(t, []exportedStepAttestation{
		{Step: "build", Type: spdxType, Kind: exportedtypes.May},
		{Step: "kratos", Type: structuredDataType, Kind: exportedtypes.Always},
	}, got)
	assert.Nil(t, exportedStepAttestations([]byte("not json")))
	assert.Contains(t, got[1].warning(), "Step 'kratos': "+structuredDataType+" is always exported")
}

func TestValidateSteersAnExportedStepAttestationToExternal(t *testing.T) {
	withExportedTypes(t)
	draft := templatedDraft(t)
	raw, err := os.ReadFile(draft)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	for _, step := range doc["steps"].(map[string]any) {
		s := step.(map[string]any)
		s["attestations"] = append(s["attestations"].([]any), map[string]any{"type": structuredDataType})
	}
	raw, err = json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(draft, raw, 0o600))

	stdout, _, err := executeCmdOutput("policy", "validate", "-p", draft)
	require.NoError(t, err, "a warning, not an error; output:\n%s", stdout)
	require.Contains(t, stdout, "Warnings:")
	require.Contains(t, stdout, structuredDataType+" is always exported to its own envelope")
	require.Contains(t, stdout, "externalAttestations")
}

func TestVerifyHintsExternalAttestationsForAnExportedType(t *testing.T) {
	withExportedTypes(t)
	f := newOfflineVerifyFixture(t)
	const gitType = "https://aflock.ai/attestations/git/v0.1"
	evidencePath := f.collection(t, "run.json", "kratos", []string{gitType}, fmt.Sprintf(
		`{"name": "%s/commithash:%s", "digest": {"sha1": "%s"}}`, gitType, gitSHA1Hex, gitSHA1Hex))

	t.Run("exported type", func(t *testing.T) {
		p := f.policy(t, "policy-sd.dsse.json", map[string][]string{"kratos": {gitType, structuredDataType}})
		_, _, err := f.verify(t, p, "-a", evidencePath, "--subjects", "sha1:"+gitSHA1Hex)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "hint: "+structuredDataType+" is always exported to its own envelope")
		assert.Contains(t, err.Error(), "externalAttestations")
	})

	t.Run("ordinary type gets no hint", func(t *testing.T) {
		p := f.policy(t, "policy-cr.dsse.json", map[string][]string{"kratos": {gitType, commandrun.Type}})
		_, _, err := f.verify(t, p, "-a", evidencePath, "--subjects", "sha1:"+gitSHA1Hex)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "externalAttestations")
	})
}
