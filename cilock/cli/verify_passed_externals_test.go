// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0
// jade:ring local

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// A passing verify names the external attestation that decided it. A caller that records which
// attestation stood for a commit (the lander's Break-Glass trailer names it by gitoid) had no way to
// learn it: the JSON verdict named a passing step's subject but nothing about externals, and
// --vsa-outfile refuses a policy with no step naming the subject.
func TestVerifyJSONNamesPassedExternals(t *testing.T) {
	f := newOfflineVerifyFixture(t)
	artifact := filepath.Join(f.dir, "out.bin")
	require.NoError(t, os.WriteFile(artifact, []byte("verified artifact\n"), 0o600))
	digest := artifactSHA256Hex(t, artifact)
	const stepType = "https://aflock.ai/attestations/git/v0.1"
	const childType = "https://example.com/child/v1"
	evidence := f.collection(t, "build.att.json", "build", []string{stepType}, fmt.Sprintf(`{"name":"out.bin","digest":{"sha256":%q}}`, digest))
	child := f.writeSigned(t, "child.att.json", intoto.PayloadType, []byte(fmt.Sprintf(`{
		"_type": "https://in-toto.io/Statement/v1",
		"predicateType": %q,
		"subject": [{"name":"out.bin","digest":{"sha256":%q}}],
		"predicate": {"ok": true}
	}`, childType, digest)))

	raw, err := os.ReadFile(f.policy(t, "steps.signed.json", map[string][]string{"build": {stepType}}))
	require.NoError(t, err)
	var env struct {
		Payload []byte `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(raw, &env))
	var doc map[string]any
	require.NoError(t, json.Unmarshal(env.Payload, &doc))
	doc["externalAttestations"] = map[string]any{
		"child": map[string]any{
			"name":          "child",
			"predicateType": childType,
			"functionaries": []any{map[string]any{"type": "publickey", "publickeyid": f.keyID}},
			"required":      true,
		},
	}
	withExternal, err := json.Marshal(doc)
	require.NoError(t, err)
	policyPath := f.writeSigned(t, "external.signed.json", policy.PolicyPredicate, withExternal)

	stdout, stderr, err := f.verify(t, policyPath, "-a", evidence, "-a", child, "-f", artifact)
	require.NoError(t, err, "%s", stderr)
	var v VerifyVerdict
	require.NoError(t, json.Unmarshal([]byte(stdout), &v), stdout)
	require.True(t, v.Passed)
	require.Len(t, v.PassedExternals, 1, stdout)
	require.Equal(t, "child", v.PassedExternals[0].Name)
	require.Len(t, v.PassedExternals[0].References, 1, stdout)
	// The reference is the child envelope, never the step collection that also passed.
	require.Contains(t, v.PassedExternals[0].References[0], "child.att.json", stdout)
}

// The report lists only passed envelopes, sorted, by external name, and drops an external with none.
func TestPassedExternalsReport(t *testing.T) {
	pass := func(ref string) policy.PassedExternal {
		return policy.PassedExternal{Envelope: source.StatementEnvelope{Envelope: dsse.Envelope{Payload: []byte("x")}, Reference: ref}}
	}
	got := passedExternalsReport(map[string]policy.ExternalResult{
		"z":       {Passed: []policy.PassedExternal{pass("b"), pass("a"), pass("a")}},
		"a":       {Passed: []policy.PassedExternal{pass("c")}, Rejected: []policy.RejectedExternal{{Envelope: source.StatementEnvelope{Reference: "rejected"}}}},
		"none":    {Rejected: []policy.RejectedExternal{{Envelope: source.StatementEnvelope{Reference: "r"}}}},
		"skipped": {Skipped: true},
		"noref":   {Passed: []policy.PassedExternal{pass("")}},
	})
	require.Equal(t, []PassedExternalReport{
		{Name: "a", References: []string{"c"}},
		{Name: "z", References: []string{"a", "b"}},
	}, got)
	require.Nil(t, passedExternalsReport(nil))
}
