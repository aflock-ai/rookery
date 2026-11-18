// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0
// jade:ring local

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/require"
)

// The text a customer reads from `cilock verify` after a v4.11.0 policy
// behaviour change. Each golden names the change, the part of the customer's
// policy or evidence that caused it (by the policy's own names), and the fix.
// Changing one of these strings is a customer-facing change: update the docs
// (site/docs/reference/policy-schema.md) with it.
const (
	goldenFailedVSARefusal = `external attestation "release-gate": signed verificationResult is "FAILED", not PASSED. ` +
		`Since cilock v4.11.0 an external refuses a non-PASSED verification summary even when an allowed functionary signed it ` +
		`(earlier versions admitted it unless Rego denied it). ` +
		`Fix: make the run that produced it pass. Only if this external's regopolicies deny every result you do not accept, ` +
		`set "admitFailedVerdicts": true on externalAttestations "release-gate"`

	// The uri warnings take the repository path as %[1]s: the load warning
	// fires once per process per entry, so each run uses fresh repositories
	// (-count=2 runs the test twice in one process).
	goldenStepURIGlobWarning = `step "build" functionary 1: certConstraint.uris entry "https://github.com/%[1]s/.github/workflows/release.yml*" has no '@', ` +
		`so its trailing '*' matches any ref and any workflow file whose name starts with the same text; ` +
		`pin the ref that should sign, for example "https://github.com/%[1]s/.github/workflows/release.yml@refs/heads/main", ` +
		`or write "https://github.com/%[1]s/.github/workflows/release.yml@*" to allow any ref that contains no '@' ` +
		`(not "@**": it also matches a different workflow file whose name contains '@'); a glob matches the part before '@' ignoring case, so "@*" also admits a workflow file whose name differs only in case; the exact ref does not. ` +
		`This is a warning: the policy still verifies as written`

	goldenExternalURIGlobWarning = `external attestation "release-gate" functionary 1: certConstraint.uris entry "https://github.com/%[1]s/.github/workflows/gate.yaml*" has no '@', ` +
		`so its trailing '*' matches any ref and any workflow file whose name starts with the same text; ` +
		`pin the ref that should sign, for example "https://github.com/%[1]s/.github/workflows/gate.yaml@refs/heads/main", ` +
		`or write "https://github.com/%[1]s/.github/workflows/gate.yaml@*" to allow any ref that contains no '@' ` +
		`(not "@**": it also matches a different workflow file whose name contains '@'); a glob matches the part before '@' ignoring case, so "@*" also admits a workflow file whose name differs only in case; the exact ref does not. ` +
		`This is a warning: the policy still verifies as written`
)

// uriWarningRun numbers the runs of the uri warning test within a process.
var uriWarningRun atomic.Int64

type upgradeMessageFixture struct {
	*offlineVerifyFixture
	artifact, evidence string
	digest             string
	base               map[string]any
}

func newUpgradeMessageFixture(t *testing.T) *upgradeMessageFixture {
	t.Helper()
	f := newOfflineVerifyFixture(t)
	artifact := filepath.Join(f.dir, "out.bin")
	require.NoError(t, os.WriteFile(artifact, []byte("verified artifact\n"), 0o600))
	digest := artifactSHA256Hex(t, artifact)
	const gitType = "https://aflock.ai/attestations/git/v0.1"
	evidence := f.collection(t, "build.att.json", "build", []string{gitType}, fmt.Sprintf(`{"name":"out.bin","digest":{"sha256":%q}}`, digest))
	raw, err := os.ReadFile(f.policy(t, "steps.signed.json", map[string][]string{"build": {gitType}}))
	require.NoError(t, err)
	var env struct {
		Payload []byte `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(raw, &env))
	var base map[string]any
	require.NoError(t, json.Unmarshal(env.Payload, &base))
	return &upgradeMessageFixture{offlineVerifyFixture: f, artifact: artifact, evidence: evidence, digest: digest, base: base}
}

// vsa writes a signed SLSA VSA about the artifact whose predicate carries the
// given verificationResult members, verbatim.
func (u *upgradeMessageFixture) vsa(t *testing.T, name, resultMembers string) string {
	t.Helper()
	stmt := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/verification_summary/v1",`+
		`"subject":[{"name":"out.bin","digest":{"sha256":%q}}],`+
		`"predicate":{"verifier":{"id":"https://example.com/verifier"},"timeVerified":"2026-01-01T00:00:00Z","policy":{"uri":"https://example.com/p"},%s,"verifiedLevels":[]}}`,
		u.digest, resultMembers)
	return u.writeSigned(t, name, intoto.PayloadType, []byte(stmt))
}

// policy signs the base policy plus a required "release-gate" VSA external.
// edit may change the decoded document before it is signed.
func (u *upgradeMessageFixture) policy(t *testing.T, name string, edit func(doc map[string]any)) string {
	t.Helper()
	var doc map[string]any
	b, err := json.Marshal(u.base)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &doc))
	doc["externalAttestations"] = map[string]any{"release-gate": map[string]any{
		"name":          "release-gate",
		"predicateType": "https://slsa.dev/verification_summary/v1",
		"functionaries": []any{map[string]any{"type": "publickey", "publickeyid": u.keyID}},
		"required":      true,
	}}
	if edit != nil {
		edit(doc)
	}
	out, err := json.Marshal(doc)
	require.NoError(t, err)
	return u.writeSigned(t, name, policy.PolicyPredicate, out)
}

func globRoot(uri string) map[string]any {
	return map[string]any{"type": "root", "certConstraint": map[string]any{
		"commonname": "*", "dnsnames": []any{"*"}, "emails": []any{"*"}, "organizations": []any{"*"}, "roots": []any{"*"},
		"uris": []any{uri},
	}}
}

// TestVerifyUpgradeMessage_FailedVSAExternal pins what `cilock verify` says
// when a required VSA external's signed verificationResult is not PASSED
// (#20633): a denial (exit 1) whose error names the external by its policy
// name, the signed value, the change, and the admitFailedVerdicts field. The
// control proves the named fix is the one that works.
func TestVerifyUpgradeMessage_FailedVSAExternal(t *testing.T) {
	u := newUpgradeMessageFixture(t)
	strict := u.policy(t, "strict.signed.json", nil)

	for name, members := range map[string]string{
		"FAILED":                     `"verificationResult":"FAILED"`,
		"case-variant duplicate key": `"verificationResult":"FAILED","VerificationResult":"PASSED"`,
	} {
		t.Run(name, func(t *testing.T) {
			vsa := u.vsa(t, "child.vsa.json", members)
			_, stderr, err := u.verify(t, strict, "-a", u.evidence, "-a", vsa, "-f", u.artifact, "--format", "text")
			require.Error(t, err, "%s", stderr)
			verdict, code := classifyVerifyFailure(err)
			require.Equal(t, VerdictDenied, verdict)
			require.Equal(t, ExitDenied, code)
			require.Equal(t, ExitDenied, exitCodeFor(err), "cilock verify exits 1 on this denial")
			require.Contains(t, err.Error(), `required external attestation "release-gate" (predicateType=https://slsa.dev/verification_summary/v1) rejected by all 1 matching envelopes`)
			require.Contains(t, err.Error(), "refused: "+goldenFailedVSARefusal)
		})
	}

	// A signer controls verificationResult. However long it is, the reason
	// `cilock verify` prints is not clipped, so the opt-in never appears
	// without its condition.
	t.Run("a long signed result does not clip the fix", func(t *testing.T) {
		vsa := u.vsa(t, "long.vsa.json", `"verificationResult":"`+strings.Repeat("F", 250)+`"`)
		_, stderr, err := u.verify(t, strict, "-a", u.evidence, "-a", vsa, "-f", u.artifact, "--format", "text")
		require.Error(t, err, "%s", stderr)
		require.NotContains(t, err.Error(), "bytes omitted")
		require.Contains(t, err.Error(), `Only if this external's regopolicies deny every result you do not accept, `+
			`set "admitFailedVerdicts": true on externalAttestations "release-gate"`)
	})

	t.Run("admitFailedVerdicts true admits it", func(t *testing.T) {
		optIn := u.policy(t, "optin.signed.json", func(doc map[string]any) {
			doc["externalAttestations"].(map[string]any)["release-gate"].(map[string]any)["admitFailedVerdicts"] = true
		})
		vsa := u.vsa(t, "child.vsa.json", `"verificationResult":"FAILED"`)
		_, stderr, err := u.verify(t, optIn, "-a", u.evidence, "-a", vsa, "-f", u.artifact, "--format", "text")
		require.NoError(t, err, "%s", stderr)
	})
}

// TestVerifyUpgradeMessage_URIGlobMissingRef pins the load-time warning for a
// certConstraint.uris glob that ends a workflow file in a bare '*' (#20571),
// on a step functionary and on an external functionary: the warning names the
// step or external, the entry, and the spelling to write, and the verify
// verdict is unchanged.
func TestVerifyUpgradeMessage_URIGlobMissingRef(t *testing.T) {
	u := newUpgradeMessageFixture(t)
	run := uriWarningRun.Add(1)
	stepRepo := fmt.Sprintf("acme/golden-step-%d", run)
	extRepo := fmt.Sprintf("acme/golden-ext-%d", run)
	globbed := u.policy(t, "glob.signed.json", func(doc map[string]any) {
		build := doc["steps"].(map[string]any)["build"].(map[string]any)
		build["functionaries"] = append(build["functionaries"].([]any),
			globRoot("https://github.com/"+stepRepo+"/.github/workflows/release.yml*"))
		ext := doc["externalAttestations"].(map[string]any)["release-gate"].(map[string]any)
		ext["functionaries"] = append(ext["functionaries"].([]any),
			globRoot("https://github.com/"+extRepo+"/.github/workflows/gate.yaml*"))
	})
	vsa := u.vsa(t, "child.vsa.json", `"verificationResult":"PASSED"`)
	_, stderr, err := u.verify(t, globbed, "-a", u.evidence, "-a", vsa, "-f", u.artifact, "--format", "text")
	require.NoError(t, err, "a warning never changes the verdict: %s", stderr)
	require.Contains(t, stderr, fmt.Sprintf(goldenStepURIGlobWarning, stepRepo))
	require.Contains(t, stderr, fmt.Sprintf(goldenExternalURIGlobWarning, extRepo))
}
