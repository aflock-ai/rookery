// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0
// jade:ring local

package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// actionsMarker is a GitHub Actions legacy workflow command. The runner honours
// `##[` anywhere in a line of stdout (testifysec/judge#21406).
const actionsMarker = "##[set-output]x"

// verifyJSONMarker runs verify --format json to a denial and checks that
// stdout carries no raw `##[` while decoding to the same verdict.
func verifyJSONMarker(t *testing.T, d *denialFixture, policyPath string, evidence ...string) VerifyVerdict {
	t.Helper()
	args := make([]string, 0, 2+2*len(evidence))
	args = append(args, "-f", d.artifact)
	for _, e := range evidence {
		args = append(args, "-a", e)
	}
	stdout, _, err := d.verify(t, policyPath, args...)
	var exit *VerifyExitError
	require.ErrorAs(t, err, &exit)
	require.Equal(t, ExitDenied, exit.Code)
	assert.NotContains(t, stdout, "##[", "a raw marker on stdout is a live workflow command")
	var v VerifyVerdict
	require.NoError(t, json.Unmarshal([]byte(stdout), &v), stdout)
	// Re-encoding the decoded verdict without the escape gives the bytes the
	// command wrote before the fix, and escaping those gives stdout exactly.
	plain, err := json.MarshalIndent(v, "", "  ")
	require.NoError(t, err)
	assert.Contains(t, string(plain), "##[", "the marker survives decoding")
	assert.Equal(t, strings.ReplaceAll(string(plain)+"\n", "##[", `##\u005b`), stdout)
	return v
}

func TestVerifyJSONEscapesMarkerInRegoDeny(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	rego := policy.RegoPolicy{Name: "release-commit", Module: []byte(
		"package release\n\ndeny[msg] {\n\tinput.commithash != \"0000\"\n\tmsg := \"" + actionsMarker + "\"\n}\n")}
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build", rego)}})
	v := verifyJSONMarker(t, d, policyPath, build)
	require.Len(t, v.Steps, 1)
	assert.True(t, slices.ContainsFunc(v.Steps[0].Rejections, func(r string) bool {
		return strings.Contains(r, "policy was denied due to: "+actionsMarker)
	}), "%q", v.Steps[0].Rejections)
}

func TestVerifyJSONEscapesMarkerInExternalRefusal(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	vsa := d.writeSigned(t, "gate.vsa.json", intoto.PayloadType, []byte(fmt.Sprintf(
		`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/verification_summary/v1",`+
			`"subject":[{"name":"out.bin","digest":{"sha256":%q}}],`+
			`"predicate":{"verifier":{"id":"https://example.com/verifier"},"timeVerified":"2026-01-01T00:00:00Z","policy":{"uri":"https://example.com/p"},"verificationResult":"FAILED","verifiedLevels":[]}}`,
		d.digest)))
	name := "gate" + actionsMarker
	policyPath := d.sign(t, policy.Policy{
		Steps: map[string]policy.Step{"build": d.step("build")},
		ExternalAttestations: map[string]policy.ExternalAttestation{name: {
			Name:          name,
			PredicateType: "https://slsa.dev/verification_summary/v1",
			Functionaries: []policy.Functionary{{Type: "PublicKey", PublicKeyID: d.keyID}},
			Required:      true,
		}},
	})
	v := verifyJSONMarker(t, d, policyPath, build, vsa)
	require.Len(t, v.Externals, 1)
	assert.Equal(t, name, v.Externals[0].External)
	assert.Contains(t, v.Externals[0].Refusals[0], name)
	assert.Contains(t, v.Error, name)
}

// A verdict without the marker is written exactly as before.
func TestWriteVerifyVerdictJSONUnchangedWithoutMarker(t *testing.T) {
	v := VerifyVerdict{Passed: false, Verdict: VerdictDenied, Error: "failed to verify policy: # [x] #[y]",
		Steps: []DenialStep{{Step: "build", Rejections: []string{"[##]", "##"}}}}
	var buf strings.Builder
	require.NoError(t, writeVerifyVerdictJSON(&buf, v))
	want, err := json.MarshalIndent(v, "", "  ")
	require.NoError(t, err)
	assert.Equal(t, string(want)+"\n", buf.String())
}
