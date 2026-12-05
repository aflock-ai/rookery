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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	pv4AflockV03 = "https://aflock.ai/policy/v0.3"
	pv4AflockV04 = "https://aflock.ai/policy/v0.4"
)

func pv4Source(waiver, additions string) string {
	doc := `{"expires":"2030-01-01T00:00:00Z","steps":{"build":{"name":"build","attestations":[]},` +
		`"review":{"name":"review","attestations":[]` + waiver + `}}` + additions + `}`
	return doc
}

const (
	pv4Waiver = `,"waiver":{"functionaries":[{"type":"root","certConstraint":{"roots":["r"],` +
		`"emails":["alice@example.com"],"minassurancelevel":"aal2"}}],"maxTtl":"24h","separate":true}`
	pv4AgentWaiver = `,"waiver":{"functionaries":[{"type":"root","certConstraint":{"roots":["r"],` +
		`"emails":["alice@example.com"]}}],"maxTtl":"24h"}`
	pv4Additions = `,"additions":{"person-review":{"requesters":["self"]}}`
)

func TestSign_WaiverSignsAsV04(t *testing.T) {
	src := pv4Source(pv4Waiver, "")
	env, err := pv7Sign(t, src)
	require.NoError(t, err)
	require.Equal(t, pv4AflockV04, env.PayloadType)
	require.Equal(t, src, string(env.Payload))

	_, err = pv7Sign(t, src, "-t", pv4AflockV03)
	require.ErrorContains(t, err, "waiver-needs-policy-v0.4")
}

// Additions are parsed but not yet evaluated, so every verifier refuses a
// policy that declares them; sign refuses it first.
func TestSign_AdditionsAreRefusedUntilEvaluated(t *testing.T) {
	_, err := pv7Sign(t, pv4Source("", pv4Additions))
	require.ErrorContains(t, err, "additions-not-evaluated")
	_, err = pv7Sign(t, pv4Source("", pv4Additions), "-t", pv4AflockV03)
	require.ErrorContains(t, err, "waiver-needs-policy-v0.4")
}

// A waiver an agent could sign (no aal2 pin) is refused before anything is
// signed: every verifier refuses it.
func TestSign_WaiverTheVerifierWouldRefuseIsNotSigned(t *testing.T) {
	_, err := pv7Sign(t, pv4Source(pv4AgentWaiver, ""))
	require.ErrorContains(t, err, "waiver-invalid")
}

// Review finding: a document that is not a policy keeps the caller's type,
// even when it has a top-level "additions" member.
func TestSign_NonPolicyWithAdditionsKeepsItsType(t *testing.T) {
	for _, doc := range []string{
		`{"additions":{"README.md":2},"deletions":{}}`,
		`{"steps":{},"additions":{"README.md":2}}`,
		`{"steps":{"review":{"waiver":false}}}`,
	} {
		env, err := pv7Sign(t, doc, "-t", "application/json")
		require.NoError(t, err, doc)
		require.Equal(t, "application/json", env.PayloadType)
		require.Equal(t, doc, string(env.Payload))
	}
}

// The policy decoder folds case, so a "Waiver" member is a waiver and the
// policy is signed as v0.4.
func TestSign_CaseFoldedWaiverSignsAsV04(t *testing.T) {
	env, err := pv7Sign(t, pv4Source(strings.Replace(pv4Waiver, `"waiver"`, `"Waiver"`, 1), ""))
	require.NoError(t, err)
	require.Equal(t, pv4AflockV04, env.PayloadType)
}

// A null additions member still needs v0.4: a verifier before v0.4 refuses
// the member whatever its value.
func TestSign_NullAdditionsSignsAsV04(t *testing.T) {
	src := pv4Source("", `,"additions":null`)
	env, err := pv7Sign(t, src)
	require.NoError(t, err)
	require.Equal(t, pv4AflockV04, env.PayloadType)
}

func TestResolvePolicyPayloadType_V04(t *testing.T) {
	waiver := []byte(pv4Source(pv4Waiver, ""))
	got, err := resolvePolicyPayloadType(false, pv7LegacyV01, waiver)
	require.NoError(t, err)
	require.Equal(t, pv4AflockV04, got)
	got, err = resolvePolicyPayloadType(true, pv4AflockV04, waiver)
	require.NoError(t, err)
	require.Equal(t, pv4AflockV04, got)

	// appliesTo alone still chooses v0.3, and an explicit v0.4 carries it.
	scoped := []byte(`{"expires":"2030-01-01T00:00:00Z","steps":{"b":{"name":"b","attestations":[]},` +
		`"r":{"name":"r","attestations":[],"appliesTo":{"class":"deploy"}}}}`)
	got, err = resolvePolicyPayloadType(false, pv7LegacyV01, scoped)
	require.NoError(t, err)
	require.Equal(t, pv4AflockV03, got)
	got, err = resolvePolicyPayloadType(true, pv4AflockV04, scoped)
	require.NoError(t, err)
	require.Equal(t, pv4AflockV04, got)
}
