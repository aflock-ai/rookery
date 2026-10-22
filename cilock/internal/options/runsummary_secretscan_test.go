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

package options

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// #14622: two planted keys showed up as one warning log line among thirty,
// the summary said "attestor: secretscan ran", and --summary short dropped
// even the warning. The findings are now a summary line in every mode.
func findingsSummary() *RunSummary {
	return &RunSummary{
		Step:           "hygiene",
		Signer:         "file",
		WrappedCommand: &WrappedCommand{ExitCode: 0},
		Attestors:      []AttestorOutcome{{Name: "secretscan", Status: AttestorStatusRan}},
		SecretScan: &SecretScanReport{Findings: []SecretScanFinding{
			{RuleID: "aws-access-token", Location: "file:app.py", Line: 3},
			{RuleID: "stripe-access-token", Location: "product:dist/app.py", Line: 4},
			{RuleID: "generic-api-key", Location: "attestation:environment"},
		}},
	}
}

const wantFindingsLine = "secretscan: 3 findings: aws-access-token at app.py:3, stripe-access-token at dist/app.py:4, generic-api-key at attestation:environment"

func TestSecretScanFindingsLineInFullSummary(t *testing.T) {
	var b bytes.Buffer
	findingsSummary().WriteHuman(&b)
	out := b.String()
	require.Contains(t, out, "\n  "+wantFindingsLine, out)
	require.Contains(t, out, "--attestor-secretscan-fail-on-detection", "the line names the flag that makes findings fail the run")
	require.Contains(t, out, "exit code is unchanged")
}

func TestSecretScanFindingsLineInShortSummary(t *testing.T) {
	var b bytes.Buffer
	findingsSummary().WriteShort(&b, false, "")
	lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	require.Len(t, lines, 2, b.String())
	require.True(t, strings.HasPrefix(lines[0], "cilock run: step hygiene "), lines[0])
	require.True(t, strings.HasPrefix(lines[1], "cilock run: "+wantFindingsLine), lines[1])
	require.Contains(t, lines[1], "--attestor-secretscan-fail-on-detection")
}

// With fail-on-detection the run already fails on the findings; the line
// still lists them, without suggesting the flag that is already set.
func TestSecretScanFindingsLineWhenTheAttestorFailed(t *testing.T) {
	s := findingsSummary()
	s.Attestors[0].Status = AttestorStatusFailed
	var b bytes.Buffer
	s.WriteShort(&b, true, "")
	require.Contains(t, b.String(), wantFindingsLine)
	require.NotContains(t, b.String(), "--attestor-secretscan-fail-on-detection")
}

func TestSecretScanNoFindingsNoLine(t *testing.T) {
	for _, s := range []*RunSummary{
		{Step: "x", Signer: "file"},
		{Step: "x", Signer: "file", SecretScan: &SecretScanReport{}},
	} {
		var full, short bytes.Buffer
		s.WriteHuman(&full)
		s.WriteShort(&short, false, "")
		require.NotContains(t, full.String(), "secretscan:")
		require.NotContains(t, short.String(), "secretscan:")
	}
}

// A run with hundreds of findings stays one readable line; the attestation
// has them all.
func TestSecretScanFindingsLineIsCapped(t *testing.T) {
	s := &RunSummary{Step: "x", Signer: "file", SecretScan: &SecretScanReport{}}
	for i := 1; i <= 25; i++ {
		s.SecretScan.Findings = append(s.SecretScan.Findings, SecretScanFinding{RuleID: "r", Location: "file:f.go", Line: i})
	}
	line := s.secretScanLine()
	require.True(t, strings.HasPrefix(line, "secretscan: 25 findings: r at f.go:1, "), line)
	require.Contains(t, line, fmt.Sprintf("r at f.go:%d, +%d more", maxListedFindings, 25-maxListedFindings))
	require.NotContains(t, line, fmt.Sprintf("f.go:%d,", maxListedFindings+1))
}

// Rule ids come from a gitleaks config the repository can supply, and
// locations from file names: both are sanitized before the terminal.
func TestSecretScanFindingsLineSanitizes(t *testing.T) {
	s := &RunSummary{Step: "x", Signer: "file", SecretScan: &SecretScanReport{Findings: []SecretScanFinding{
		{RuleID: "evil\x1b[2J", Location: "file:a\rb.py", Line: 1},
	}}}
	line := s.secretScanLine()
	require.NotContains(t, line, "\x1b")
	require.NotContains(t, line, "\r")
	require.Contains(t, line, `evil\x1b[2J at a\x0db.py:1`)
}

func TestSecretScanFindingsInJSON(t *testing.T) {
	var b bytes.Buffer
	require.NoError(t, findingsSummary().WriteJSON(&b))
	var got struct {
		SecretScan struct {
			Count    int `json:"count"`
			Findings []struct {
				RuleID   string `json:"rule_id"`
				Location string `json:"location"`
				Line     int    `json:"line"`
			} `json:"findings"`
		} `json:"secretscan"`
	}
	require.NoError(t, json.Unmarshal(b.Bytes(), &got))
	require.Equal(t, 3, got.SecretScan.Count)
	require.Equal(t, "aws-access-token", got.SecretScan.Findings[0].RuleID)
	require.Equal(t, "file:app.py", got.SecretScan.Findings[0].Location)
	require.Equal(t, 3, got.SecretScan.Findings[0].Line)
}
