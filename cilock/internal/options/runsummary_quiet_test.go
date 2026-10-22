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
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/stretchr/testify/require"
)

// localKeyRun is the /try shape: a key signer, offline, bound to a commit,
// with no git remote.
func localKeyRun(audience string) *RunSummary {
	s := &RunSummary{
		Step:           "hygiene",
		Signer:         "file",
		WrappedCommand: &WrappedCommand{ExitCode: 0},
		Subjects: []RunSubject{
			{Name: "https://aflock.ai/attestations/git/v0.1/commithash:0d69bcc8a1f2e3d4c5b6a7980123456789abcdef"},
		},
	}
	s.ComputeStandardsAssessment(false)
	s.Standards = standards.Compute(standards.Observations{Signed: true, Principal: standards.PrincipalKey}, standards.ScopeRun, audience)
	return s
}

func human(s *RunSummary) string {
	var b bytes.Buffer
	s.WriteHuman(&b)
	return b.String()
}

// #14623: a local run printed 35 lines of "to reach L1/L2/L3" and "to reach
// ALPS-1/2" steps on every run, identical each time. The default summary now
// has one standards line pointing at --explain.
func TestStandardsBlockIsOneLineWithoutExplain(t *testing.T) {
	out := human(localKeyRun(standards.AudienceHuman))
	require.NotContains(t, out, "to reach")
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "standards:") {
			lines = append(lines, l)
		}
	}
	require.Equal(t, []string{
		"  standards:  SLSA Build ceiling none, ALPS 0.1 at most ALPS-0 in this setup " +
			"(observed ceilings, NOT verified levels); --explain prints the basis and 8 next steps",
	}, lines, out)
}

func TestExplainPrintsTheStandardsBlock(t *testing.T) {
	s := localKeyRun(standards.AudienceHuman)
	s.ExplainStandards = true
	out := human(s)
	require.Contains(t, out, "standards: observed ceilings, NOT verified levels")
	require.Contains(t, out, "to reach L1:")
	require.Contains(t, out, "to reach ALPS-1:")
	require.NotContains(t, out, "--explain prints")
}

// --json is the complete record whatever the human summary shows.
func TestJSONKeepsEveryNextStepWithoutExplain(t *testing.T) {
	s := localKeyRun(standards.AudienceHuman)
	var b bytes.Buffer
	require.NoError(t, s.WriteJSON(&b))
	var got struct {
		Standards standards.Guidance `json:"standards"`
	}
	require.NoError(t, json.Unmarshal(b.Bytes(), &got))
	require.Len(t, got.Standards.NextSteps, len(s.Standards.NextSteps))
	require.NotEmpty(t, got.Standards.NextSteps)
}

// #14624: under an agent, the summary printed the catalog's agent_action
// ("Ask your human to run ...", "tell your human that ..."). The text is now
// the same for any reader, and who must act is the next step's actor.
func TestAgentRunSummaryIsTheSameNeutralText(t *testing.T) {
	for _, explain := range []bool{false, true} {
		h, a := localKeyRun(standards.AudienceHuman), localKeyRun(standards.AudienceAgent)
		h.ExplainStandards, a.ExplainStandards = explain, explain
		require.Equal(t, human(h), human(a))
		for _, phrase := range []string{"your human", "Ask your", "tell your", "You cannot", "yourself"} {
			require.NotContains(t, human(a), phrase)
		}
	}
	var b bytes.Buffer
	require.NoError(t, localKeyRun(standards.AudienceAgent).WriteJSON(&b))
	require.NotContains(t, b.String(), "your human")
	require.Contains(t, b.String(), `"actor": "person"`)
}

// #14625: a commit-bound run with no git remote printed "(no git remote
// subject - attestation will NOT correlate to a repo product)", which reads
// as "this evidence will not count". Pushgate matches it by the commit.
func TestAnchorNamesTheCommitWhenThereIsNoRemote(t *testing.T) {
	out := human(localKeyRun(standards.AudienceHuman))
	require.Contains(t, out, "  anchor:     git commit 0d69bcc8a1f2\n")
	require.NotContains(t, out, "NOT correlate")
	require.NotContains(t, out, "no git remote")
}

// With a platform in play the missing remote still costs the product link,
// and the line says exactly that.
func TestAnchorSaysWhatAMissingRemoteCostsOnThePlatform(t *testing.T) {
	s := localKeyRun(standards.AudienceHuman)
	s.PlatformURL = "https://platform.example.com"
	out := human(s)
	require.Contains(t, out, "  anchor:     git commit 0d69bcc8a1f2 (no git remote, so the platform cannot link this attestation to a repo product)\n")
	require.NotContains(t, out, "NOT correlate")
}

func TestAnchorWithNeitherRemoteNorCommit(t *testing.T) {
	s := localKeyRun(standards.AudienceHuman)
	s.Subjects = nil
	out := human(s)
	require.Contains(t, out, "  anchor:     none (no git remote or commit subject, so neither a platform repo product nor a commit-bound gate such as Pushgate can match this attestation)\n")
}

// Item 7 of the /try feedback: `&lt;your build command&gt;` in output. No
// cilock text path HTML-escapes; the nearest thing was the --json result,
// which encoding/json writes as \u003cyour build command\u003e. A reader
// that shows the raw JSON sees escapes instead of the command.
func TestJSONDoesNotEscapeAngleBrackets(t *testing.T) {
	var b bytes.Buffer
	require.NoError(t, localKeyRun(standards.AudienceHuman).WriteJSON(&b))
	require.Contains(t, b.String(), "<your build command>")
	require.NotContains(t, b.String(), `\u003c`)
	require.NotContains(t, b.String(), "&lt;")
}
