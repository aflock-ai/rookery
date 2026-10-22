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

package options

import (
	"fmt"
	"io"
	"strings"
)

// SummaryMode selects how much of the human run summary cilock prints to
// stderr (#12581). It never changes the wrapped command's own output, the
// signed evidence, or the --json result on stdout.
type SummaryMode string

const (
	// SummaryFull is the complete self-explaining summary, standards
	// guidance included. The interactive default.
	SummaryFull SummaryMode = "full"
	// SummaryShort is one line (two when the trace has gaps): step, verdict,
	// where the evidence went, and the tracer. The CI default.
	SummaryShort SummaryMode = "short"
	// SummaryNone prints nothing on success. A failure still prints the
	// short line, and errors are reported as always.
	SummaryNone SummaryMode = "none"

	// SummaryEnv sets the mode once for every cilock run in a job (a shared
	// library or a shell hook) without editing each invocation.
	SummaryEnv = "CILOCK_SUMMARY"
	// SummaryFlag is the flag name on run and attest.
	SummaryFlag = "summary"
	// ExplainFlag prints the standards block (basis and next steps) in the
	// human summary (#14623).
	ExplainFlag = "explain"
)

// SummaryFlagUsage is the --summary help text, shared by every command that
// registers the flag.
const SummaryFlagUsage = "How much run summary to print on stderr: 'full' (everything, " +
	"with one standards line; --" + ExplainFlag + " adds the standards next steps), 'short' (one line: step, verdict, evidence, tracer) or " +
	"'none' (nothing on success; failures and errors still print). Defaults to 'short' when " +
	"a CI environment is detected (CI=true, JENKINS_URL, GITHUB_ACTIONS, GITLAB_CI, ...) and " +
	"'full' otherwise; also settable via " + SummaryEnv + ". 'short' and 'none' also lower the " +
	"default --log-level to warn and error. The wrapped command's output, the signed evidence " +
	"and the --json result are never affected."

// ciMarkers are environment variables whose presence (any non-empty value)
// means the process runs under that CI system.
var ciMarkers = []string{
	"JENKINS_URL",
	"GITHUB_ACTIONS",
	"GITLAB_CI",
	"BUILDKITE",
	"CIRCLECI",
	"TF_BUILD",               // Azure Pipelines
	"TEAMCITY_VERSION",       // TeamCity
	"CODEBUILD_BUILD_ID",     // AWS CodeBuild
	"BITBUCKET_BUILD_NUMBER", // Bitbucket Pipelines
	"TRAVIS",
}

// DetectCI reports whether the environment is a CI job: a provider marker is
// set, or CI is set to anything but an explicit false ("false", "0").
func DetectCI(getenv func(string) string) bool {
	for _, k := range ciMarkers {
		if getenv(k) != "" {
			return true
		}
	}
	switch v := strings.ToLower(strings.TrimSpace(getenv("CI"))); v {
	case "", "false", "0":
		return false
	}
	return true
}

// ResolveSummaryMode applies flag > CILOCK_SUMMARY > environment default. An
// unknown value from either source is an error, never a silent fallback.
func ResolveSummaryMode(flagVal string, flagChanged bool, getenv func(string) string) (SummaryMode, error) {
	raw, source := flagVal, "--"+SummaryFlag
	if !flagChanged {
		raw, source = getenv(SummaryEnv), SummaryEnv
	}
	if strings.TrimSpace(raw) == "" {
		if DetectCI(getenv) {
			return SummaryShort, nil
		}
		return SummaryFull, nil
	}
	switch m := SummaryMode(strings.ToLower(strings.TrimSpace(raw))); m {
	case SummaryFull, SummaryShort, SummaryNone:
		return m, nil
	}
	return "", fmt.Errorf("invalid %s value %q (valid: full, short, none; set by --%s or %s)",
		source, raw, SummaryFlag, SummaryEnv)
}

// SummaryRequested reports whether the operator chose the mode (the flag or
// CILOCK_SUMMARY) rather than leaving it to the environment default. Only a
// requested full summary names this host's own addresses (#13622): full is the
// interactive default, and the interactive terminal is the one being recorded.
func SummaryRequested(flagChanged bool, getenv func(string) string) bool {
	return flagChanged || strings.TrimSpace(getenv(SummaryEnv)) != ""
}

// DefaultLogLevel is the log level a mode implies when --log-level was not
// given: the per-stage progress lines are part of what short and none quiet.
func (m SummaryMode) DefaultLogLevel(fallback string) string {
	switch m {
	case SummaryShort:
		return "warn"
	case SummaryNone:
		return "error"
	}
	return fallback
}

// ShortSecretScanLine is the secretscan findings line in the short form,
// newline included, or "" when the scan found nothing. --summary none prints
// it on success too: findings are what a quiet log must still show (#14622).
func (s *RunSummary) ShortSecretScanLine() string {
	if line := s.secretScanLine(); line != "" {
		return "cilock run: " + line + "\n"
	}
	return ""
}

// WriteShort prints the short summary: one line with the step, the verdict,
// the command exit, failed attestors, where the evidence went and the tracer;
// then a line for secretscan findings, and one when the trace is partial. notUploaded, when non-empty,
// is the remedy for evidence that was signed but not stored on the platform.
func (s *RunSummary) WriteShort(w io.Writer, runFailed bool, notUploaded string) {
	var b strings.Builder
	verdict := "ok"
	if runFailed {
		verdict = "FAILED"
	}
	fmt.Fprintf(&b, "cilock run: step %s %s", sanitizeForTerminal(orNone(s.Step)), verdict)
	if s.WrappedCommand != nil {
		fmt.Fprintf(&b, ", command exit %d%s", s.WrappedCommand.ExitCode, CommandExitHint(s.WrappedCommand.ExitCode))
	}
	for _, a := range s.Attestors {
		if a.Status == AttestorStatusFailed {
			fmt.Fprintf(&b, ", attestor %s failed", sanitizeForTerminal(a.Name))
		}
	}
	fmt.Fprintf(&b, "; signer %s", sanitizeForTerminal(orNone(s.Signer)))
	if s.Uploaded && s.Gitoid != "" {
		fmt.Fprintf(&b, ", stored gitoid %s", sanitizeForTerminal(s.Gitoid))
	}
	if s.OutFile != "" {
		fmt.Fprintf(&b, ", outfile %s", sanitizeForTerminal(s.OutFile))
	}
	if notUploaded != "" {
		fmt.Fprintf(&b, ", NOT uploaded to the platform (%s)", notUploaded)
	}
	c := s.TraceCoverage
	if c != nil && c.Complete {
		fmt.Fprintf(&b, "; trace %s complete", sanitizeForTerminal(c.Tracer))
	}
	b.WriteString("; --summary full for details\n")
	b.WriteString(s.ShortSecretScanLine())
	if c != nil && !c.Complete {
		gaps := make([]string, 0, len(c.Gaps))
		for _, g := range c.Gaps {
			gaps = append(gaps, sanitizeForTerminal(g))
		}
		fmt.Fprintf(&b, "cilock run: trace %s PARTIAL (gaps: %s)\n", sanitizeForTerminal(c.Tracer), strings.Join(gaps, ", "))
	}
	_, _ = io.WriteString(w, b.String())
}
