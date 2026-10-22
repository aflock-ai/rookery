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
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/secretscan"
	"github.com/stretchr/testify/require"
)

// plantedToken is a GitHub PAT shape, built at run time and written by the
// wrapped script in two halves, so neither this file nor the command line
// the command-run attestor records carries it whole.
const plantedHalfA, plantedHalfB = "ghp_", "Zx8Qw2Lm9Rt4Vb7Np3Ks6Hd1Fg5Jc0Ty8Ue2W"

func plantScript() string {
	return `printf 'token = "%s%s"\n' ` + plantedHalfA + ` ` + plantedHalfB + ` > app.py`
}

// #14622 end to end: a planted key, the CI default (--summary short), no
// fail-on-detection. The findings line names the rule and the file and
// line, the secret appears nowhere in cilock's output, and the exit code is
// still 0.
func TestRunSecretScanFindingsReachTheShortSummary(t *testing.T) {
	skipWithoutSh(t)
	r := runCilockSummary(t, []string{"CI=true"}, plantScript(), "-a", "secretscan")
	require.Equal(t, 0, r.exit, "findings alone never change the exit code:\n%s", r.stderr)
	stderr := string(r.stderr)
	// One token can match more than one gitleaks rule, so the count is not pinned.
	require.Regexp(t, `cilock run: secretscan: \d+ findings?: `, stderr)
	require.Contains(t, stderr, "app.py:1", stderr)
	require.Contains(t, stderr, "--attestor-secretscan-fail-on-detection", stderr)
	require.NotContains(t, stderr, plantedHalfA+plantedHalfB, "the secret never reaches the terminal")
	require.NotContains(t, string(r.stdout), plantedHalfA+plantedHalfB)
}

// --summary none is silent on success, except for findings: a planted key is
// the one thing a quiet CI log must still say.
func TestRunSecretScanFindingsReachSummaryNone(t *testing.T) {
	skipWithoutSh(t)
	r := runCilockSummary(t, []string{"CI=true"}, plantScript(), "-a", "secretscan", "--summary", "none")
	require.Equal(t, 0, r.exit, string(r.stderr))
	lines := cilockLines(t, r)
	var found []string
	for _, l := range lines {
		if strings.HasPrefix(l, "cilock run: secretscan: ") {
			found = append(found, l)
		}
	}
	require.Len(t, found, 1, "%s", strings.Join(lines, "\n"))
}

func TestRunSecretScanFindingsInJSONSummary(t *testing.T) {
	skipWithoutSh(t)
	r := runCilockSummary(t, []string{"CI=true"}, plantScript(), "-a", "secretscan", "--json")
	require.Equal(t, 0, r.exit, string(r.stderr))
	var got struct {
		SecretScan struct {
			Count    int `json:"count"`
			Findings []struct {
				RuleID string `json:"rule_id"`
				Line   int    `json:"line"`
			} `json:"findings"`
		} `json:"secretscan"`
	}
	require.NoError(t, json.Unmarshal(r.stdout, &got), string(r.stdout))
	require.Positive(t, got.SecretScan.Count)
	require.Len(t, got.SecretScan.Findings, got.SecretScan.Count)
	require.NotEmpty(t, got.SecretScan.Findings[0].RuleID)
	require.Equal(t, 1, got.SecretScan.Findings[0].Line)
	// The wrapped command's argv carries the halves; the joined secret is
	// nowhere.
	require.NotContains(t, string(r.stdout), plantedHalfA+plantedHalfB)
}

func TestStampSecretScanCopiesRuleLocationAndLineOnly(t *testing.T) {
	a := secretscan.New()
	a.Findings = []secretscan.Finding{
		{RuleID: "aws-access-token", Location: "file:app.py", Line: 3, Description: "AWS", Fingerprint: "hmac-sha256:ab"},
	}
	s := &options.RunSummary{}
	stampSecretScan(s, []attestation.Attestor{a})
	require.NotNil(t, s.SecretScan)
	require.Equal(t, []options.SecretScanFinding{{RuleID: "aws-access-token", Location: "file:app.py", Line: 3}}, s.SecretScan.Findings)

	s = &options.RunSummary{}
	stampSecretScan(s, []attestation.Attestor{secretscan.New()})
	require.Nil(t, s.SecretScan, "a scan with no findings adds nothing")
}

func TestWriteRunReportNonePrintsOnlyFindings(t *testing.T) {
	s := &options.RunSummary{Step: "x", Signer: "file", SecretScan: &options.SecretScanReport{
		Findings: []options.SecretScanFinding{{RuleID: "r", Location: "file:a.py", Line: 2}},
	}}
	var b bytes.Buffer
	writeRunReport(&b, options.SummaryNone, s, false, "")
	require.True(t, strings.HasPrefix(b.String(), "cilock run: secretscan: 1 finding: r at a.py:2"), b.String())
	require.Equal(t, 1, strings.Count(b.String(), "\n"))

	b.Reset()
	writeRunReport(&b, options.SummaryNone, &options.RunSummary{Step: "x"}, false, "")
	require.Empty(t, b.String(), "none stays silent on a clean success")
}

// The flag that makes findings fail the run was behind --help-advanced, so
// nobody who saw a findings warning could find it.
func TestRunHelpShowsSecretScanFailOnDetection(t *testing.T) {
	stdout, _, err := executeCmdOutput("run", "--help")
	require.NoError(t, err)
	require.Contains(t, stdout, "--attestor-secretscan-fail-on-detection")
}
