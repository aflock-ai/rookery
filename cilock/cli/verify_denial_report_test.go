// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0
// jade:ring local

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const denialGitType = "https://aflock.ai/attestations/git/v0.1"

// denialFixture is one artifact, the policy key, and evidence about the
// artifact, for driving `cilock verify --format json` to a denial.
type denialFixture struct {
	*offlineVerifyFixture
	artifact, digest string
}

func newDenialFixture(t *testing.T) *denialFixture {
	t.Helper()
	f := newOfflineVerifyFixture(t)
	artifact := filepath.Join(f.dir, "out.bin")
	require.NoError(t, os.WriteFile(artifact, []byte("verified artifact\n"), 0o600))
	return &denialFixture{offlineVerifyFixture: f, artifact: artifact, digest: artifactSHA256Hex(t, artifact)}
}

func (d *denialFixture) subject() string {
	return fmt.Sprintf(`{"name":"out.bin","digest":{"sha256":%q}}`, d.digest)
}

func (d *denialFixture) step(name string, rego ...policy.RegoPolicy) policy.Step {
	return policy.Step{
		Name:          name,
		Functionaries: []policy.Functionary{{Type: "PublicKey", PublicKeyID: d.keyID}},
		Attestations:  []policy.Attestation{{Type: denialGitType, RegoPolicies: rego}},
	}
}

// sign writes p, trusting the fixture key plus extra, as a signed policy.
func (d *denialFixture) sign(t *testing.T, p policy.Policy, extra ...*offlineVerifyFixture) string {
	t.Helper()
	p.Expires = metav1.Time{Time: time.Now().Add(time.Hour)}
	p.PublicKeys = map[string]policy.PublicKey{d.keyID: {KeyID: d.keyID, Key: d.publicKey}}
	for _, e := range extra {
		p.PublicKeys[e.keyID] = policy.PublicKey{KeyID: e.keyID, Key: e.publicKey}
	}
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	return d.writeSigned(t, "policy.signed.json", policy.PolicyPredicate, raw)
}

// deny runs verify, requires a denial (exit 1), and returns the JSON verdict
// and the error text, both with the per-run temp dir replaced.
func (d *denialFixture) deny(t *testing.T, policyPath string, evidence ...string) (VerifyVerdict, string) {
	t.Helper()
	args := make([]string, 0, 2+2*len(evidence))
	args = append(args, "-f", d.artifact)
	for _, e := range evidence {
		args = append(args, "-a", e)
	}
	stdout, _, err := d.verify(t, policyPath, args...)
	require.Error(t, err)
	var exit *VerifyExitError
	require.ErrorAs(t, err, &exit)
	assert.Equal(t, ExitDenied, exit.Code)
	var v VerifyVerdict
	require.NoError(t, json.Unmarshal([]byte(stdout), &v), stdout)
	assert.False(t, v.Passed)
	assert.Equal(t, VerdictDenied, v.Verdict)
	// error is exactly what the command returned; summary is its first line.
	assert.Equal(t, err.Error(), v.Error)
	first, _, _ := strings.Cut(v.Error, "\n")
	assert.Equal(t, first, v.Summary)
	t.Logf("verdict JSON:\n%s", stdout)
	return v, d.norm(err.Error())
}

// norm replaces the per-run temp dir so paths can be pinned.
func (d *denialFixture) norm(s string) string { return strings.ReplaceAll(s, d.dir, "<DIR>") }

// stepNames lists the refused steps in report order.
func stepNames(v VerifyVerdict) []string {
	out := make([]string, 0, len(v.Steps))
	for _, s := range v.Steps {
		out = append(out, s.Step)
	}
	return out
}

func TestVerifyDenialReport_ExternalRefused(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	vsa := d.writeSigned(t, "gate.vsa.json", intoto.PayloadType, []byte(fmt.Sprintf(
		`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/verification_summary/v1",`+
			`"subject":[{"name":"out.bin","digest":{"sha256":%q}}],`+
			`"predicate":{"verifier":{"id":"https://example.com/verifier"},"timeVerified":"2026-01-01T00:00:00Z","policy":{"uri":"https://example.com/p"},"verificationResult":"FAILED","verifiedLevels":[]}}`,
		d.digest)))
	policyPath := d.sign(t, policy.Policy{
		Steps: map[string]policy.Step{"build": d.step("build")},
		ExternalAttestations: map[string]policy.ExternalAttestation{"release-gate": {
			Name:          "release-gate",
			PredicateType: "https://slsa.dev/verification_summary/v1",
			Functionaries: []policy.Functionary{{Type: "PublicKey", PublicKeyID: d.keyID}},
			Required:      true,
		}},
	})
	v, errText := d.deny(t, policyPath, build, vsa)
	// The refusal's wording belongs to the policy package; pin its place here.
	refusal := policy.ErrExternalVerdictNotPassed{External: "release-gate", Result: "FAILED"}
	assert.Equal(t, []DenialExternal{{External: "release-gate", Refusals: []string{refusal.Error()}}}, v.Externals)
	assert.Empty(t, v.Steps, "build passed")
	assert.Equal(t, "failed to verify policy: attestors failed with error messages", v.Summary)
	// The error text is what it was before this report existed.
	assert.Equal(t, "failed to verify policy: attestors failed with error messages\n"+
		`attestor policyverify failed: failed to verify policy: required external attestation "release-gate" (predicateType=https://slsa.dev/verification_summary/v1) rejected by all 1 matching envelopes: `+
		`searched for subjects [sha256:`+d.digest+`, sha256:fbdb4db003e7c25900343cf099fa56ff385e71604d882796d8590cdbf05f095b]; 1 candidate(s) found; `+
		`candidate <DIR>/gate.vsa.json with subjects [out.bin (sha256)] refused: `+refusal.Error()+
		` (detected: the FAILED verification summary is recorded)`, errText)
}

func TestVerifyDenialReport_MissingStep(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build"), "test": d.step("test")}})
	v, errText := d.deny(t, policyPath, build)
	assert.Equal(t, []string{"test"}, stepNames(v))
	assert.Contains(t, v.Steps[0].Rejections, policy.ErrNoCollections{Step: "test"}.Error())
	assert.Empty(t, v.Externals)
	assert.Equal(t, "failed to verify policy: policy verification failed", errText)
}

func TestVerifyDenialReport_FunctionaryMismatch(t *testing.T) {
	d := newDenialFixture(t)
	other := newOfflineVerifyFixture(t)
	build := other.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build")}}, other)
	v, errText := d.deny(t, policyPath, build)
	assert.Equal(t, []string{"build"}, stepNames(v))
	assert.Contains(t, v.Steps[0].Rejections,
		"no verifiers matched the allowed functionaries for step build: failed to validate functionary of KeyID "+d.keyID+
			" in step build: verifier with ID "+other.keyID+" is not a public key verifier or a x509 verifier")
	assert.Equal(t, "failed to verify policy: policy verification failed", errText)
}

func TestVerifyDenialReport_RegoDeny(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	rego := policy.RegoPolicy{Name: "release-commit", Module: []byte("package release\n\ndeny[msg] {\n\tinput.commithash != \"0000\"\n\tmsg := \"commit is not the release commit\"\n}\n")}
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build", rego)}})
	v, errText := d.deny(t, policyPath, build)
	assert.Equal(t, []string{"build"}, stepNames(v))
	// The deny message is not in error; it is in the step's rejections.
	assert.NotContains(t, v.Error, "commit is not the release commit")
	assert.True(t, slices.ContainsFunc(v.Steps[0].Rejections, func(r string) bool {
		return strings.Contains(r, "policy was denied due to: commit is not the release commit")
	}), "%q", v.Steps[0].Rejections)
	assert.Equal(t, "failed to verify policy: policy verification failed", errText)
}

// Several refused steps report in step-name order, whatever order the policy
// map yields them.
func TestVerifyDenialReport_SortedSteps(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	steps := map[string]policy.Step{"build": d.step("build")}
	for _, name := range []string{"zeta", "alpha", "mid"} {
		steps[name] = d.step(name)
	}
	policyPath := d.sign(t, policy.Policy{Steps: steps})
	for range 3 {
		v, _ := d.deny(t, policyPath, build)
		assert.Equal(t, []string{"alpha", "mid", "zeta"}, stepNames(v))
	}
}

// A passing verify carries none of the denial fields.
func TestVerifyDenialReport_AbsentOnPass(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build")}})
	stdout, _, err := d.verify(t, policyPath, "-f", d.artifact, "-a", build)
	require.NoError(t, err)
	var top map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(stdout), &top))
	for _, key := range []string{"summary", "steps", "externals", "error"} {
		assert.NotContains(t, top, key)
	}
	var exit *VerifyExitError
	assert.False(t, errors.As(err, &exit))
}

// Every rejection is reported as recorded, in order and without
// deduplication; every typed external in the verify error is found, through
// joins and wrappers, and listed by name.
func TestDenialStepsAndExternalsAreRaw(t *testing.T) {
	same := errors.New("timestamp constraint failed")
	steps := map[string]policy.StepResult{
		"b": {Step: "b", Rejected: []policy.RejectedCollection{{Reason: same}, {Reason: same}, {Reason: policy.ErrNoPassedCollections{Step: "b"}}}},
		"a": {Step: "a", Rejected: []policy.RejectedCollection{{Reason: errors.New("x")}}},
		"p": {Step: "p", Passed: []policy.PassedCollection{{}}},
	}
	assert.Equal(t, []DenialStep{
		{Step: "a", Rejections: []string{"x"}},
		{Step: "b", Rejections: []string{same.Error(), same.Error(), policy.ErrNoPassedCollections{Step: "b"}.Error()}},
	}, denialSteps(steps))

	verdict := policy.ErrExternalVerdictNotPassed{External: "gate", Result: "FAILED"}
	// The pointer form is wrapped on purpose (see no_verdict_test.go in attestation/policy).
	var rejected error = &policy.ErrExternalAttestationRejected{Name: "gate", Rejections: []error{verdict, errors.New("y")}}
	verifyErr := errors.Join(
		fmt.Errorf("attestor policyverify failed: %w", rejected),
		errors.New("attestor sbom failed: exit 3"),
		policy.ErrMissingExternalAttestation{Name: "approval", PredicateType: "t"},
	)
	assert.Equal(t, []DenialExternal{
		{External: "approval", Refusals: []string{policy.ErrMissingExternalAttestation{Name: "approval", PredicateType: "t"}.Error()}},
		{External: "gate", Refusals: []string{verdict.Error(), "y"}},
	}, denialExternals(verifyErr))
}
