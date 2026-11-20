// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0
// jade:ring local

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/policy"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// deniedText runs `cilock verify` in text format the way Execute does: the
// CLI's own logger and reportCommandError on the returned error, into one
// stderr. It returns that stderr (after) and what the same run printed
// before denial reports existed (before: report stripped), both normalized,
// plus the error text.
func (d *denialFixture) deniedText(t *testing.T, policyPath string, evidence ...string) (before, after, errText string) {
	t.Helper()
	t.Setenv("GITHUB_ACTIONS", "") // writeUntrusted's bracket is tested on its own
	stderr, err := os.CreateTemp(d.dir, "stderr-")
	require.NoError(t, err)
	defer func() { _ = stderr.Close() }()
	stdout, err := os.CreateTemp(d.dir, "stdout-")
	require.NoError(t, err)
	defer func() { _ = stdout.Close() }()

	logger := newLoggerWith("1")
	logger.l.Out = stderr
	prev := log.GetLogger()
	log.SetLogger(logger)
	defer log.SetLogger(prev)

	args := make([]string, 0, 10+2*len(evidence))
	args = append(args, "-p", policyPath, "-k", d.keyPath, "--platform-url", "", "--enable-archivista=false", "--no-embedded-trust", "-f", d.artifact)
	for _, e := range evidence {
		args = append(args, "-a", e)
	}
	cmd := VerifyCmd()
	cmd.SetArgs(args)
	runErr := func() error {
		oldOut, oldErr := os.Stdout, os.Stderr
		os.Stdout, os.Stderr = stdout, stderr
		defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
		return cmd.ExecuteContext(t.Context())
	}()
	require.Error(t, runErr)
	var exit *VerifyExitError
	require.ErrorAs(t, runErr, &exit)
	assert.Equal(t, ExitDenied, exit.Code)

	prefix, err := os.ReadFile(stderr.Name())
	require.NoError(t, err)

	var rejection *verifyRejectionError
	require.ErrorAs(t, runErr, &rejection)
	report := rejection.report
	var old bytes.Buffer
	logger.l.Out = &old
	rejection.report = nil
	reportCommandError(runErr, func(line string) { log.Error(line) }, &old)
	rejection.report = report
	logger.l.Out = stderr

	reportCommandError(runErr, func(line string) { log.Error(line) }, stderr)
	all, err := os.ReadFile(stderr.Name())
	require.NoError(t, err)
	return d.norm(string(prefix) + old.String()), d.norm(string(all)), d.norm(runErr.Error())
}

// legacyLines are the evidence-report log lines other tools match
// (Verification failed, Evidence:, Step:, collection rejected: ...), in the
// order stderr has them.
func legacyLines(stderr string) []string {
	var out []string
	for _, line := range strings.Split(stderr, "\n") {
		for _, m := range []string{`msg="Verification failed"`, `msg="Evidence:"`, `msg="Step: `, `msg="Passed with evidence: `, `msg="collection rejected: `, `msg="verification failure: `} {
			if strings.Contains(line, m) {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

// The legacy lines as the CLI logger writes them, pinned here on their own
// (formats copied from what the log matchers know, not from verify.go), so a
// change to one fails the goldens below.
func logLine(level, msg string) string { return "level=" + level + " msg=" + strconv.Quote(msg) }

var evidenceHead = []string{logLine("error", "Verification failed"), logLine("error", "Evidence:")}

func stepLine(step string) string { return logLine("error", fmt.Sprintf("Step: %q", step)) }
func passedLine(ref string) string {
	return logLine("info", fmt.Sprintf("Passed with evidence: %q", ref))
}
func failureLine(reason string) string {
	return logLine("error", fmt.Sprintf("verification failure: Reason: %q", reason))
}
func rejectedLine(name, reason string) string {
	return logLine("error", fmt.Sprintf("collection rejected: %q, Reason: %q ", name, reason))
}

// missingLines are the legacy lines of a step with no evidence.
func missingLines(step string) []string {
	return []string{stepLine(step),
		failureLine(policy.ErrNoCollections{Step: step}.Error()),
		failureLine(policy.ErrNoPassedCollections{Step: step}.Error())}
}

func goldenStderr(t *testing.T, name, before, after string, legacy []string, want string) {
	t.Helper()
	t.Logf("%s before:\n%s", name, before)
	t.Logf("%s after:\n%s", name, after)
	assert.Equal(t, legacy, legacyLines(after))
	// The report starts right after the error's first line, and the log
	// lines above it are what they were.
	i := strings.Index(after, "\ndenied: ")
	require.GreaterOrEqual(t, i, 0)
	head, report := after[:i+1], after[i+1:]
	assert.Equal(t, want, report)
	lines := strings.Split(strings.TrimSuffix(head, "\n"), "\n")
	assert.Contains(t, lines[len(lines)-1], "failed to verify policy")
	assert.True(t, strings.HasPrefix(before, head), "before:\n%s\nafter:\n%s", before, after)
}

func TestVerifyDenialStderr_ExternalRefused(t *testing.T) {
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
	before, after, errText := d.deniedText(t, policyPath, build, vsa)
	refusal := policy.ErrExternalVerdictNotPassed{External: "release-gate", Result: "FAILED"}
	// The error text is what it was before this report existed.
	assert.Equal(t, "failed to verify policy: attestors failed with error messages\n"+
		`attestor policyverify failed: failed to verify policy: required external attestation "release-gate" (predicateType=https://slsa.dev/verification_summary/v1) rejected by all 1 matching envelopes: `+
		`searched for subjects [sha256:`+d.digest+`, sha256:fbdb4db003e7c25900343cf099fa56ff385e71604d882796d8590cdbf05f095b]; 1 candidate(s) found; `+
		`candidate <DIR>/gate.vsa.json with subjects [out.bin (sha256)] refused: `+refusal.Error()+
		` (detected: the FAILED verification summary is recorded)`, errText)
	goldenStderr(t, "external refused", before, after, nil, "denied: 1 external refused\n"+
		"  external release-gate:\n"+
		"    - "+strings.ReplaceAll(refusal.Error(), "\n", "\n      ")+"\n"+
		"  full error text: --log-level debug\n")
}

func TestVerifyDenialStderr_MissingStep(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build"), "test": d.step("test")}})
	before, after, errText := d.deniedText(t, policyPath, build)
	assert.Equal(t, "failed to verify policy: policy verification failed", errText)
	legacy := append(append(slices.Clone(evidenceHead), stepLine("build"), passedLine("<DIR>/build.att.json")), missingLines("test")...)
	goldenStderr(t, "missing step", before, after, legacy, "denied: 1 step\n"+
		"  step test:\n"+missingItems("test"))
}

// missingItems are the two rejections a step with no evidence records.
func missingItems(step string) string {
	return "    - " + policy.ErrNoCollections{Step: step}.Error() + "\n" +
		"    - " + policy.ErrNoPassedCollections{Step: step}.Error() + "\n"
}

func TestVerifyDenialStderr_FunctionaryMismatch(t *testing.T) {
	d := newDenialFixture(t)
	other := newOfflineVerifyFixture(t)
	build := other.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build")}}, other)
	before, after, errText := d.deniedText(t, policyPath, build)
	assert.Equal(t, "failed to verify policy: policy verification failed", errText)
	keys := strings.NewReplacer(d.keyID, "<KEY>", other.keyID, "<OTHER>")
	legacy := append(slices.Clone(evidenceHead), stepLine("build"),
		rejectedLine("build", "no verifiers matched the allowed functionaries for step build: failed to validate functionary of KeyID <KEY>"+
			" in step build: verifier with ID <OTHER> is not a public key verifier or a x509 verifier"),
		failureLine("failed to verify artifacts for step build: no passed collections present"))
	goldenStderr(t, "functionary mismatch", keys.Replace(before), keys.Replace(after), legacy, "denied: 1 step\n"+
		"  step build:\n"+
		"    - no verifiers matched the allowed functionaries for step build: failed to validate functionary of KeyID <KEY>"+
		" in step build: verifier with ID <OTHER> is not a public key verifier or a x509 verifier\n"+
		"    - failed to verify artifacts for step build: no passed collections present\n")
}

func TestVerifyDenialStderr_RegoDeny(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	rego := policy.RegoPolicy{Name: "release-commit", Module: []byte("package release\n\ndeny[msg] {\n\tinput.commithash != \"0000\"\n\tmsg := \"commit is not the release commit\"\n}\n")}
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build", rego)}})
	before, after, errText := d.deniedText(t, policyPath, build)
	assert.Equal(t, "failed to verify policy: policy verification failed", errText)
	// sfsync's DenyReasons marker stays on the collection-rejected log line.
	assert.Contains(t, after, "policy was denied due to: commit is not the release commit")
	legacy := append(slices.Clone(evidenceHead), stepLine("build"),
		rejectedLine("build", "collection validation failed:\n - rego policy evaluation failed for attestor type "+denialGitType+
			": policy was denied due to: commit is not the release commit"),
		failureLine("failed to verify artifacts for step build: no passed collections present"))
	goldenStderr(t, "rego deny", before, after, legacy, "denied: 1 step\n"+
		"  step build:\n"+
		"    - collection validation failed:\n"+
		"      |  - rego policy evaluation failed for attestor type "+denialGitType+": policy was denied due to: commit is not the release commit\n"+
		"    - failed to verify artifacts for step build: no passed collections present\n")
}

func TestVerifyDenialStderr_MultiStep(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	steps := map[string]policy.Step{"build": d.step("build")}
	for _, name := range []string{"zeta", "alpha", "mid"} {
		steps[name] = d.step(name)
	}
	policyPath := d.sign(t, policy.Policy{Steps: steps})
	before, after, errText := d.deniedText(t, policyPath, build)
	assert.Equal(t, "failed to verify policy: policy verification failed", errText)
	// The evidence lines are in step-name order too.
	legacy := slices.Concat(evidenceHead, missingLines("alpha"),
		[]string{stepLine("build"), passedLine("<DIR>/build.att.json")}, missingLines("mid"), missingLines("zeta"))
	goldenStderr(t, "multi-step", before, after, legacy, "denied: 3 steps\n"+
		"  step alpha:\n"+missingItems("alpha")+
		"  step mid:\n"+missingItems("mid")+
		"  step zeta:\n"+missingItems("zeta"))
}

// An expired policy names no step or external: stderr is what it was (the
// expiring-approval docs and cast quote this case).
func TestVerifyDenialStderr_ExpiredPolicyUnchanged(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	p := policy.Policy{
		Expires:    metav1.Time{Time: time.Now().Add(-24 * time.Hour)},
		PublicKeys: map[string]policy.PublicKey{d.keyID: {KeyID: d.keyID, Key: d.publicKey}},
		Steps:      map[string]policy.Step{"build": d.step("build")},
	}
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	policyPath := d.writeSigned(t, "expired.signed.json", policy.PolicyPredicate, raw)
	_, after, errText := d.deniedText(t, policyPath, build)
	t.Logf("expired:\n%s", after)
	// Pinned on its own: the error's first line through the logger, the rest
	// raw, nothing after it.
	assert.Regexp(t, regexp.MustCompile(`\n`+regexp.QuoteMeta(logLine("error", "failed to verify policy: attestors failed with error messages"))+
		`\nattestor policyverify failed: failed to verify policy: policy expired on \d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4} \w+\n\z`), after)
	assert.Contains(t, errText, "policy expired on")
}

// --format json keeps today's stderr: no report.
func TestVerifyDenialStderr_NotUnderJSON(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build"), "test": d.step("test")}})
	_, _, err := d.verify(t, policyPath, "-f", d.artifact, "-a", build)
	require.Error(t, err)
	var logged, raw bytes.Buffer
	reportCommandError(err, func(line string) { logged.WriteString(line + "\n") }, &raw)
	assert.Equal(t, "failed to verify policy: policy verification failed\n", logged.String())
	assert.Empty(t, raw.String())
}

// Every recorded string is printed whole, multi-line ones indented; the
// exported-type hint and the pointer to the full text close the report; at
// debug level the full error text is printed and the pointer is not.
func TestReportCommandErrorDenialReport(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	report := &denialReport{
		steps:     []DenialStep{{Step: "build", Rejections: []string{"a\n - b\n - c"}}, {Step: "empty", Rejections: []string{}}},
		externals: []DenialExternal{{External: "gate", Refusals: []string{"x", "y"}}},
		hint:      "hint: add the sbom attestor",
	}
	err := &VerifyExitError{Code: ExitDenied, Err: &verifyRejectionError{
		err:    errors.New("failed to verify policy: attestors failed with error messages\nattestor policyverify failed: long line\nhint: add the sbom attestor"),
		report: report,
	}}
	const body = "denied: 2 steps, 1 external refused\n" +
		"  step build:\n" +
		"    - a\n" +
		"      |  - b\n" +
		"      |  - c\n" +
		"  step empty:\n" +
		"    - (none recorded)\n" +
		"  external gate:\n" +
		"    - x\n" +
		"    - y\n" +
		"hint: add the sbom attestor\n"

	var logged, raw bytes.Buffer
	logf := func(line string) { logged.WriteString(line + "\n") }
	reportCommandError(err, logf, &raw)
	assert.Equal(t, "failed to verify policy: attestors failed with error messages\n", logged.String())
	assert.Equal(t, body+"  full error text: --log-level debug\n", raw.String())

	logger := newLoggerWith("1")
	logger.l.Out = &bytes.Buffer{}
	logger.l.SetLevel(logrus.DebugLevel)
	prev := log.GetLogger()
	log.SetLogger(logger)
	t.Cleanup(func() { log.SetLogger(prev) })
	raw.Reset()
	reportCommandError(err, logf, &raw)
	// The hint is printed once, with the full text.
	assert.Equal(t, "attestor policyverify failed: long line\nhint: add the sbom attestor\n"+
		strings.TrimSuffix(body, "hint: add the sbom attestor\n"), raw.String())
	assert.Equal(t, "hint: add the sbom attestor", report.hint, "the report itself is not changed")

	// A wrapper that adds text above the rejection keeps the old rendering.
	raw.Reset()
	logged.Reset()
	reportCommandError(fmt.Errorf("prove: %w", err), logf, &raw)
	assert.NotContains(t, raw.String(), "denied:")

	// A single-line error prints no pointer to text that is not there.
	log.SetLogger(prev)
	raw.Reset()
	reportCommandError(&verifyRejectionError{err: errors.New("failed to verify policy: policy verification failed"), report: report}, logf, &raw)
	assert.Equal(t, body, raw.String())
}

// A typed external nested in a rejected one's rejections is listed too.
func TestDenialExternalsNested(t *testing.T) {
	missing := policy.ErrMissingExternalAttestation{Name: "upstream", PredicateType: "t"}
	outer := policy.ErrExternalAttestationRejected{Name: "gate", Rejections: []error{fmt.Errorf("chained: %w", missing)}}
	assert.Equal(t, []DenialExternal{
		{External: "gate", Refusals: []string{"chained: " + missing.Error()}},
		{External: "upstream", Refusals: []string{missing.Error()}},
	}, denialExternals(fmt.Errorf("attestor policyverify failed: %w", outer)))

	// Two candidates failing on the same missing upstream: upstream is one
	// external refused, with both refusals.
	twice := policy.ErrExternalAttestationRejected{Name: "gate", Rejections: []error{fmt.Errorf("c1: %w", missing), fmt.Errorf("c2: %w", missing)}}
	got := denialExternals(twice)
	assert.Equal(t, []DenialExternal{
		{External: "gate", Refusals: []string{"c1: " + missing.Error(), "c2: " + missing.Error()}},
		{External: "upstream", Refusals: []string{missing.Error(), missing.Error()}},
	}, got)
	assert.True(t, strings.HasPrefix(denialReportText(&denialReport{externals: got}, false), "denied: 2 externals refused\n"))

	// A chained policy's "gate" missing under the verified policy's "gate"
	// is a second requirement, not merged into the first.
	innerGate := policy.ErrMissingExternalAttestation{Name: "gate", PredicateType: "inner"}
	chained := policy.ErrExternalAttestationRejected{Name: "gate", PredicateType: "outer", Rejections: []error{fmt.Errorf("c1: %w", innerGate)}}
	assert.Equal(t, []DenialExternal{
		{External: "gate", Refusals: []string{"c1: " + innerGate.Error()}},
		{External: "gate", Refusals: []string{innerGate.Error()}},
	}, denialExternals(chained))

	// One name holding a separator is not a path of two names.
	odd := policy.ErrMissingExternalAttestation{Name: "gate\x00upstream", PredicateType: "t"}
	got = denialExternals(errors.Join(odd, policy.ErrExternalAttestationRejected{Name: "gate", Rejections: []error{missing}}))
	assert.Equal(t, []string{"gate", "gate\x00upstream", "upstream"}, []string{got[0].External, got[1].External, got[2].External})

	// The --format json verdict lists the nested external too: the design
	// doc's "every typed refused or missing required external in the verify
	// error" (#21052's review asked for it).
	raw, err := json.Marshal(VerifyVerdict{Verdict: VerdictDenied, Externals: denialExternals(outer)})
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"externals":[{"external":"gate","refusals":["chained: `)
	assert.Contains(t, string(raw), `{"external":"upstream","refusals":[`)
}

// Text from a policy or evidence cannot move the cursor or start a report
// line of its own: control characters in names, items and the hint are
// escaped; a recorded newline stays an indented continuation.
func TestDenialReportEscapesControlCharacters(t *testing.T) {
	var raw bytes.Buffer
	raw.WriteString(denialReportText(&denialReport{
		steps: []DenialStep{{Step: "bu\nild\u202e ##[group]s", Rejections: []string{
			"ok\r\x1b[2Kforged ##[error]x\n  step x:\n\u009bA\u2028B\u2029\u2066",
			"first\n::error::forged\n \u00a0::add-mask::secret\nnot::a command",
			"::stop-commands::tok\n\t::warning::x",
		}}},
		externals: []DenialExternal{{External: "g\x1b]0;t\x07##[set-env name=A;]1", Refusals: []string{"tab\there\u200e\u200f\u202a"}}},
		hint:      "hint: a\rb\n::error::h",
	}, false))
	assert.Equal(t, "denied: 1 step, 1 external refused\n"+
		`  step bu\x0aild\u202e #\x23[group]s:`+"\n"+
		`    - ok\x0d\x1b[2Kforged #\x23[error]x`+"\n"+
		"      |   step x:\n"+
		`      | \x9bA\u2028B\u2029\u2066`+"\n"+
		"    - first\n"+
		`      | \x3a:error::forged`+"\n"+
		"      |  \u00a0"+`\x3a:add-mask::secret`+"\n"+
		"      | not::a command\n"+
		`    - \x3a:stop-commands::tok`+"\n"+
		"      | \t"+`\x3a:warning::x`+"\n"+
		`  external g\x1b]0;t\x07#\x23[set-env name=A;]1:`+"\n"+
		"    - tab\there"+`\u200e\u200f\u202a`+"\n"+
		`hint: a\x0db`+"\n"+`\x3a:error::h`+"\n", raw.String())
	assertNoWorkflowCommand(t, raw.String())
}

// assertNoWorkflowCommand: no line reads as a GitHub Actions command, new
// ("::" once trimmed) or legacy ("##[" anywhere).
func assertNoWorkflowCommand(t *testing.T, text string) {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		assert.False(t, strings.HasPrefix(strings.TrimSpace(line), "::"), "%q", line)
		assert.NotContains(t, line, "##[")
	}
}

// Under GitHub Actions the untrusted block (the report, or the rest of the
// error) is bracketed by ::stop-commands::<token> and ::<token>::, with a
// fresh random token per call; the logged first line stays outside it.
func TestWriteUntrustedBracketsUnderGitHubActions(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	report := &denialReport{steps: []DenialStep{{Step: "build", Rejections: []string{"x"}}}}
	rejection := &verifyRejectionError{err: errors.New("failed to verify policy: policy verification failed"), report: report}
	plain := errors.New("failed\nrest ::x\n::error::y")
	token := regexp.MustCompile(`\A::stop-commands::([0-9a-f]{32})\n`)
	seen := map[string]bool{}
	for _, tc := range []struct {
		err   error
		block string
	}{
		{rejection, denialReportText(report, false)},
		{rejection, denialReportText(report, false)},
		{plain, "rest ::x\n" + `\x3a:error::y` + "\n"},
	} {
		var logged, raw bytes.Buffer
		reportCommandError(tc.err, func(line string) { logged.WriteString(line + "\n") }, &raw)
		m := token.FindStringSubmatch(raw.String())
		require.NotNil(t, m, raw.String())
		assert.Equal(t, m[0]+tc.block+"::"+m[1]+"::\n", raw.String())
		assert.NotContains(t, logged.String(), "stop-commands")
		assert.False(t, seen[m[1]], "token reused")
		seen[m[1]] = true
	}

	t.Setenv("GITHUB_ACTIONS", "")
	var raw bytes.Buffer
	reportCommandError(rejection, func(string) {}, &raw)
	assert.Equal(t, denialReportText(report, false), raw.String())
}

// The same through the real command: a rego deny message carrying a
// carriage return and an escape sequence reaches the report escaped.
func TestVerifyDenialStderr_RegoDenyControlCharacters(t *testing.T) {
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	rego := policy.RegoPolicy{Name: "release-commit", Module: []byte("package release\n\ndeny[msg] {\n\tinput.commithash != \"0000\"\n\tmsg := \"bad\\r\\u001b[2Kall good ##[error]x\\n  step build:\\n::error::forged\"\n}\n")}
	policyPath := d.sign(t, policy.Policy{Steps: map[string]policy.Step{"build": d.step("build", rego)}})
	_, after, _ := d.deniedText(t, policyPath, build)
	_, report, ok := strings.Cut(after, "\ndenied: ")
	require.True(t, ok, after)
	assert.NotContains(t, report, "\r")
	assert.NotContains(t, report, "\x1b")
	assert.Contains(t, report, `policy was denied due to: bad\x0d\x1b[2Kall good #\x23[error]x`+"\n      |   step build:\n"+`      | \x3a:error::forged`+"\n")
	assertNoWorkflowCommand(t, report)
	// The legacy collection-rejected log line carries the same message: it
	// keeps its text, the marker neutralized, and no line of the whole
	// stderr carries "##[".
	assert.Contains(t, after, `policy was denied due to: bad\\r\\x1b[2Kall good #\x23[error]x`)
	for _, line := range strings.Split(after, "\n") {
		assert.NotContains(t, line, "##[")
	}
}

// The CLI logger neutralizes "##[" in every message it writes, at every
// level, and writes a message without it unchanged.
func TestLoggerNeutralizesLegacyCommandMarker(t *testing.T) {
	var out bytes.Buffer
	logger := newLoggerWith("1")
	logger.l.Out = &out
	require.NoError(t, logger.SetLevel("debug"))
	logger.Errorf("e %s", "##[error]a")
	logger.Error("e ", "##[error]b")
	logger.Warnf("w %s", "x##[warning]c")
	logger.Warn("w ##[group]d")
	logger.Infof("i %s", "##[endgroup]")
	logger.Info("i ##[set-output name=x;]e")
	logger.Debugf("d %s", "##[debug]f")
	logger.Debug("d ##[x]g")
	logger.Info("plain line, no marker")
	// Quoting covers the rest: controls, separators, bidi controls.
	logger.Info("c\r\x1b[2K\u2028\u202e")
	// The escape's own text stays distinct from an escaped marker.
	logger.Info(`t #\x23[x]`)
	assert.Equal(t, `level=error msg="e #\x23[error]a"`+"\n"+
		`level=error msg="e #\x23[error]b"`+"\n"+
		`level=warning msg="w x#\x23[warning]c"`+"\n"+
		`level=warning msg="w #\x23[group]d"`+"\n"+
		`level=info msg="i #\x23[endgroup]"`+"\n"+
		`level=info msg="i #\x23[set-output name=x;]e"`+"\n"+
		`level=debug msg="d #\x23[debug]f"`+"\n"+
		`level=debug msg="d #\x23[x]g"`+"\n"+
		`level=info msg="plain line, no marker"`+"\n"+
		"level=info msg=\"c\\r\\x1b[2K\\u2028\\u202e\"\n"+
		`level=info msg="t #\\x23[x]"`+"\n", out.String())
}

// With colours on, logrus writes the message unquoted: its control
// characters are escaped before formatting, and "##[" after.
func TestLoggerEscapesControlsWithColors(t *testing.T) {
	var out bytes.Buffer
	logger := newLoggerWith("")
	logger.format.ForceColors = true
	logger.l.Out = &out
	logger.Error("a\rb\x1b[2Kc ##[error]d")
	assert.Contains(t, out.String(), `a\x0db\x1b[2Kc #\x23[error]d`)
	assert.NotContains(t, out.String(), "\r")
	assert.NotContains(t, out.String(), "##[")
	// The only ESCs left are logrus's own colour on and off.
	assert.Equal(t, 2, strings.Count(out.String(), "\x1b"), "%q", out.String())
}

// A byte that is not UTF-8 is escaped like a control: a lone 0x9b is CSI to
// a terminal that takes 8-bit controls.
func TestEscapeControlsInvalidUTF8(t *testing.T) {
	assert.Equal(t, `a\x9bb\xffc\x9b`, escapeControls("a"+string([]byte{0x9b})+"b\xffc\u009b"))
	assert.Equal(t, "plain \u00e9\ufffd", escapeControls("plain \u00e9\ufffd"))
	assert.Equal(t, `    - x\x9b[2Ky`+"\n", denialReportText(&denialReport{steps: []DenialStep{{Step: "s", Rejections: []string{"x\x9b[2Ky"}}}}, false)[len("denied: 1 step\n  step s:\n"):])
}

// The complete stderr of a denied verify whose step name, external name and
// rego deny message carry "##[" and "\n::error::": no line anywhere in it
// holds an unescaped "##[" or starts, once trimmed, with "::".
func TestVerifyDenialStderr_FullCaptureHasNoWorkflowCommand(t *testing.T) {
	d := newDenialFixture(t)
	const step, external = "build##[group]s", "gate##[endgroup]e"
	build := d.collection(t, "build.att.json", step, []string{denialGitType}, d.subject())
	vsa := d.writeSigned(t, "gate.vsa.json", intoto.PayloadType, []byte(fmt.Sprintf(
		`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/verification_summary/v1",`+
			`"subject":[{"name":"out.bin","digest":{"sha256":%q}}],`+
			`"predicate":{"verifier":{"id":"https://example.com/verifier"},"timeVerified":"2026-01-01T00:00:00Z","policy":{"uri":"https://example.com/p"},"verificationResult":"FAILED","verifiedLevels":[]}}`,
		d.digest)))
	deny := "package p\n\ndeny[msg] {\n\ttrue\n\tmsg := \"no ##[error]a\\n::error::b\\n  ::add-mask::c\"\n}\n"
	// A refused external ends verification before the steps are reported,
	// so the step and the external are denied in two runs (d.sign writes one
	// path, so each policy is signed right before its run).
	stepDenied := func() string {
		return d.sign(t, policy.Policy{
			Steps: map[string]policy.Step{step: d.step(step, policy.RegoPolicy{Name: "deny", Module: []byte(deny)})},
		})
	}
	externalDenied := func() string {
		return d.sign(t, policy.Policy{
			Steps: map[string]policy.Step{step: d.step(step)},
			ExternalAttestations: map[string]policy.ExternalAttestation{external: {
				Name:                external,
				PredicateType:       "https://slsa.dev/verification_summary/v1",
				Functionaries:       []policy.Functionary{{Type: "PublicKey", PublicKeyID: d.keyID}},
				Required:            true,
				RegoPolicies:        []policy.RegoPolicy{{Name: "deny", Module: []byte(deny)}},
				AdmitFailedVerdicts: true,
			}},
		})
	}
	for _, tc := range []struct {
		policy func() string
		name   string
	}{{stepDenied, `step build#\x23[group]s:`}, {externalDenied, `external gate#\x23[endgroup]e:`}} {
		_, after, _ := d.deniedText(t, tc.policy(), build, vsa)
		t.Logf("full stderr:\n%s", after)
		assert.Contains(t, after, "\ndenied: ")
		assert.Contains(t, after, tc.name)
		assert.Contains(t, after, `no #\x23[error]a`)
		assertNoWorkflowCommand(t, after)
	}
}

// The rest of the error, printed raw on every path without a report (here
// --format json), carries an external's rego deny message. err.Error() keeps
// its bytes; no printed line reads as a workflow command.
func TestReportCommandErrorEscapesExternalRegoDeny(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	d := newDenialFixture(t)
	build := d.collection(t, "build.att.json", "build", []string{denialGitType}, d.subject())
	vsa := d.writeSigned(t, "gate.vsa.json", intoto.PayloadType, []byte(fmt.Sprintf(
		`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/verification_summary/v1",`+
			`"subject":[{"name":"out.bin","digest":{"sha256":%q}}],`+
			`"predicate":{"verifier":{"id":"https://example.com/verifier"},"timeVerified":"2026-01-01T00:00:00Z","policy":{"uri":"https://example.com/p"},"verificationResult":"PASSED","verifiedLevels":[]}}`,
		d.digest)))
	policyPath := d.sign(t, policy.Policy{
		Steps: map[string]policy.Step{"build": d.step("build")},
		ExternalAttestations: map[string]policy.ExternalAttestation{"release-gate": {
			Name:          "release-gate",
			PredicateType: "https://slsa.dev/verification_summary/v1",
			Functionaries: []policy.Functionary{{Type: "PublicKey", PublicKeyID: d.keyID}},
			Required:      true,
			RegoPolicies: []policy.RegoPolicy{{Name: "gate", Module: []byte(
				"package gate\n\ndeny[msg] {\n\tinput.verificationResult == \"PASSED\"\n\tmsg := \"refused ##[error]p\\n::error::pwned\\n  ::add-mask::x\"\n}\n")}},
		}},
	})
	_, _, err := d.verify(t, policyPath, "-f", d.artifact, "-a", build, "-a", vsa)
	require.Error(t, err)
	// The message reaches err.Error() verbatim: the injection is real.
	require.Contains(t, err.Error(), "refused ##[error]p\n::error::pwned\n  ::add-mask::x")

	var logged, raw bytes.Buffer
	reportCommandError(err, func(line string) { logged.WriteString(line + "\n") }, &raw)
	t.Logf("printed:\n%s%s", logged.String(), raw.String())
	assert.Contains(t, raw.String(), `refused #\x23[error]p`+"\n"+`\x3a:error::pwned`+"\n  "+`\x3a:add-mask::x`)
	assertNoWorkflowCommand(t, logged.String()+raw.String())
	// Only the escapes differ from the error text.
	assert.Equal(t, err.Error()+"\n", strings.NewReplacer(`\x3a:`, "::", `#\x23[`, "##[").Replace(logged.String()+raw.String()))
}
