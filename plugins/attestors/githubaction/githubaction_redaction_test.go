// jade:ring local
// Copyright 2026 The Aflock Authors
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

package githubaction

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/redact"
	"github.com/stretchr/testify/require"
)

// The attestor cannot tell which input values are secrets: by the time it
// sees them the runner has expanded `${{ secrets.X }}`. So no value is ever
// signed, under any name, and a digest of it is not either (a digest of a
// low-entropy secret is a dictionary search away from the secret).
// docs/design/planned/github-action-input-redaction.md.
func TestInputAndOutputValuesAreNeverRecorded(t *testing.T) {
	const secret = "ghp_s3cr3tVALUEdoNotSign0123456789abcdef"
	inputs := map[string]string{
		"token":    secret,         // a name that looks secret
		"registry": secret + "-r",  // a name that does not
		"greeting": "hello",        // a public value: still not recorded
		"empty":    "",             // empty carries nothing, stays empty
		"marker":   redact.Marker,  // a literal marker is indistinguishable, fine
		"multi":    "a\n" + secret, // embedded, not whole
		"json":     `{"k":"` + secret + `"}`,
	}
	outputs := map[string]string{"token": secret + "-o", "artifact": "app.bin"}
	inCopy := clone(inputs)
	outCopy := clone(outputs)

	a := New(WithActionInputs(inputs), WithActionOutputs(outputs))

	body, err := json.Marshal(a)
	require.NoError(t, err)
	require.NotContains(t, string(body), secret, "a secret value was signed into the predicate")
	require.NotContains(t, string(body), "hello", "a public value was recorded; the attestor cannot know it is public")
	require.NotContains(t, string(body), "app.bin")

	var got struct {
		Inputs  map[string]string `json:"actioninputs"`
		Outputs map[string]string `json:"actionoutputs"`
	}
	require.NoError(t, json.Unmarshal(body, &got))
	for name, v := range inputs {
		want := redact.Marker
		if v == "" {
			want = ""
		}
		require.Contains(t, got.Inputs, name, "input name %q must stay so a policy can check it was given", name)
		require.Equal(t, want, got.Inputs[name], "input %q", name)
	}
	require.Len(t, got.Inputs, len(inputs))
	require.Equal(t, map[string]string{"token": redact.Marker, "artifact": redact.Marker}, got.Outputs)

	// The caller's maps are the ones cilock-action hands to the wrapped
	// action; redacting them in place would break the action.
	require.Equal(t, inCopy, inputs, "WithActionInputs mutated the caller's map")
	require.Equal(t, outCopy, outputs, "WithActionOutputs mutated the caller's map")

	// Redaction changes values, not shape: a body with no v0.2 field is still
	// v0.1, which the signed release policies pin.
	require.Equal(t, LegacyV01Type, a.Type())
}

func TestNilInputsStayEmpty(t *testing.T) {
	a := New(WithActionInputs(nil), WithActionOutputs(nil))
	body, err := json.Marshal(a)
	require.NoError(t, err)
	require.False(t, strings.Contains(string(body), "actioninputs"), "nil inputs must omit the field: %s", body)
}

func clone(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
