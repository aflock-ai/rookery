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
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvidenceCarryProtectedHit(t *testing.T) {
	e := &EvidenceCarry{Protected: []string{".github/**", "deploy/pushgate/**", "go.mod", "**/go.sum", "Makefile"}}
	require.NoError(t, e.Validate())
	for path, want := range map[string]bool{
		".github/workflows/ci.yml": true, ".GITHUB/x": true, "deploy/pushgate/a/b.json": true, "deploy/other": false,
		"go.mod": true, "sub/go.mod": false, "go.sum": true, "a/b/go.sum": true, "makefile": true,
		"jade/cmd/x.go": false, "": false,
	} {
		_, hit := e.ProtectedHit([]string{path})
		assert.Equal(t, want, hit, path)
	}
	first, hit := e.ProtectedHit([]string{"a.go", "go.mod", "Makefile"})
	assert.True(t, hit)
	assert.Equal(t, "go.mod", first)
	_, hit = (*EvidenceCarry)(nil).ProtectedHit([]string{".github/x"})
	assert.False(t, hit, "no declaration protects nothing and the platform never asks it")
}

func TestEvidenceCarryValidate(t *testing.T) {
	assert.NoError(t, (*EvidenceCarry)(nil).Validate())
	for name, e := range map[string]EvidenceCarry{
		"empty list":    {},
		"blank glob":    {Protected: []string{" "}},
		"absolute":      {Protected: []string{"/etc/**"}},
		"backslash":     {Protected: []string{`a\b`}},
		"empty segment": {Protected: []string{"a//b"}},
		"bad class":     {Protected: []string{"a/[x"}},
		"too many":      {Protected: make([]string, MaxEvidenceCarryProtected+1)},
	} {
		if name == "too many" {
			for i := range e.Protected {
				e.Protected[i] = "x"
			}
		}
		assert.Error(t, e.Validate(), name)
	}
}

func TestEvidenceCarryDecodesFromPolicyAndOldDecodersIgnoreIt(t *testing.T) {
	payload := []byte(`{"expires":"2030-01-01T00:00:00Z","steps":{},"evidenceCarry":{"protected":[".github/**"]}}`)
	p, err := DecodePolicyEnvelope(PolicyPredicate, payload)
	require.NoError(t, err)
	require.NotNil(t, p.EvidenceCarry)
	assert.Equal(t, []string{".github/**"}, p.EvidenceCarry.Protected)
	// No declaration: nil, so the platform evaluates the pushed commit only.
	none, err := DecodePolicyEnvelope(PolicyPredicate, []byte(`{"expires":"2030-01-01T00:00:00Z","steps":{}}`))
	require.NoError(t, err)
	assert.Nil(t, none.EvidenceCarry)
	// A strict decode (v0.4) accepts the same member, so a release can declare it under any version.
	strict, err := DecodePolicyEnvelope(PolicyPredicateV04, payload)
	require.NoError(t, err)
	require.NotNil(t, strict.EvidenceCarry)
	// The member round-trips.
	out, err := json.Marshal(p)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"evidenceCarry":{"protected":[".github/**"]}`)
}
