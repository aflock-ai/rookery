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
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	agentsession "github.com/aflock-ai/rookery/plugins/attestors/agent-session"
	agentsessionusage "github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage"
)

const (
	sessionType = "https://aflock.ai/attestations/agent-session/v0.2"
	usageType   = "https://aflock.ai/attestations/agent-session-usage/v0.1"
)

// asAgent signs as the enrolled agent.
func asAgent(options.RunOptions) string { return sessionTestPrincipal }

// assistantLine is one line of a Claude Code assistant message carrying usage.
func assistantLine(id, input, output string) string {
	return `{"type":"assistant","message":{"id":"` + id + `","model":"claude-opus-4","usage":{"input_tokens":` + input +
		`,"output_tokens":` + output + `,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}}` + "\n"
}

// TestACheckpointCarriesItsSessionsTokenUsage: the collection of a
// checkpointed action carries agent-session-usage/v0.1 bound to the same
// session, epoch and tree head as its agent-session record, counting the
// records [0, treeHead.size) only: the root's rollup, no children, the list
// not claimed complete.
func TestACheckpointCarriesItsSessionsTokenUsage(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	_, _, err := startHooked(t)
	require.NoError(t, err)
	// m1 is written twice, the last line holding its final counts; a usage
	// line holding a fraction is unreadable.
	appendLine(t, path, assistantLine("m1", "1", "2")+assistantLine("m1", "3", "40")+assistantLine("m2", "5", "6")+
		assistantLine("m3", "1.5", "1"))

	got := signedAttestations(t, asAgent, key, true, "attest", "--step", "usage")
	cp, usage := got[sessionType], got[usageType]
	require.NotNil(t, cp)
	require.NotNil(t, usage, "the checkpoint was signed without its usage")
	require.Equal(t, cp["session"].(map[string]any)["id"], usage["session"])
	require.Equal(t, cp["epoch"], usage["epoch"])
	require.Equal(t, cp["treeHead"], usage["treeHead"])
	require.Equal(t, float64(6), usage["treeHead"].(map[string]any)["size"])
	require.Equal(t, "claude-message", usage["source"])
	require.Equal(t, map[string]any{"claude-opus-4": map[string]any{"input": float64(8), "output": float64(46), "cacheRead": float64(0), "cacheWrite": float64(0)}}, usage["usage"])
	require.Equal(t, float64(2), usage["responses"])
	require.Equal(t, float64(1), usage["unreadable"])
	require.Equal(t, []any{}, usage["children"])
	require.Equal(t, false, usage["childrenComplete"])

	// A line written after the head the next checkpoint covers counts at that
	// checkpoint, and the window is cumulative from leaf 0.
	appendLine(t, path, assistantLine("m4", "100", "0"))
	next := signedAttestations(t, asAgent, key, true, "attest", "--step", "usage-2")[usageType]
	require.NotNil(t, next)
	require.Equal(t, float64(7), next["treeHead"].(map[string]any)["size"])
	require.Equal(t, float64(108), next["usage"].(map[string]any)["claude-opus-4"].(map[string]any)["input"])
	require.Equal(t, float64(3), next["responses"])
}

// TestARecordWithoutUsageIsStillSigned: a log that holds no usage signs a
// rollup with no usage field (never zero).
func TestARecordWithoutUsageIsStillSigned(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	_, _, err := startHooked(t)
	require.NoError(t, err)
	usage := signedAttestations(t, asAgent, key, true, "attest", "--step", "none")[usageType]
	require.NotNil(t, usage)
	require.NotContains(t, usage, "usage")
	require.NotContains(t, usage, "source")
	require.Equal(t, float64(0), usage["responses"])
}

// TestAFailedCountSignsTheCheckpointWithoutUsage (decision 9): when the
// records cannot be read back, or the count would sign a malformed record,
// the checkpoint is still signed, without the usage record, and the command's
// output says so.
func TestAFailedCountSignsTheCheckpointWithoutUsage(t *testing.T) {
	for name, fail := range map[string]func(path string, salt []byte, leaves []agentevent.Hash, from, to uint64) ([][]byte, error){
		"the records changed": func(string, []byte, []agentevent.Hash, uint64, uint64) ([][]byte, error) {
			return nil, agentevent.ErrRecordsChanged
		},
		// More usage records than the head covers: check refuses it.
		"a malformed record": func(_ string, _ []byte, _ []agentevent.Hash, _, to uint64) ([][]byte, error) {
			var lines [][]byte
			for i := uint64(0); i <= to; i++ {
				lines = append(lines, []byte(assistantLine(string(rune('a'+i)), "1", "1")))
			}
			return lines, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			sessionEnv(t, sessionTestPrincipal)
			key := generateTestKey(t, t.TempDir())
			_, _, err := startHooked(t)
			require.NoError(t, err)
			prev, prevOut := usageRecords, checkpointOut
			usageRecords = fail
			var out bytes.Buffer
			checkpointOut = &out
			t.Cleanup(func() { usageRecords, checkpointOut = prev, prevOut })

			got := signedAttestations(t, asAgent, key, true, "attest", "--step", "fails")
			require.NotNil(t, got[sessionType], "a failed count dropped the checkpoint")
			require.NotContains(t, got, usageType)
			require.Contains(t, out.String(), "cilock: agent-session-usage failed")
		})
	}
}

// TestUsageRidesBesideANamedRecordNotInPlaceOfIt: -a agent-session or -a
// agent-session-usage (which cannot attest unfilled) is replaced by the filled
// records, never signed twice, and neither widens the push signer's set.
func TestUsageRidesBesideANamedRecordNotInPlaceOfIt(t *testing.T) {
	cp, usage := agentsession.New(), agentsessionusage.New()
	named := []attestation.Attestor{agentsession.New(), agentsessionusage.New()}
	out := withSessionCheckpoint(named, []attestation.Attestor{cp, usage})
	require.Len(t, out, 2)
	require.Same(t, cp, out[0])
	require.Same(t, usage, out[1])
	require.Equal(t, named, withSessionCheckpoint(named, nil))

	names := []string{"git", "git-changes", "alps-evidence", "product", "material", "command-run", agentsessionusage.Name}
	set := make([]attestation.Attestor, 0, len(names))
	for _, n := range names {
		a, err := attestation.GetAttestor(n)
		require.NoError(t, err, n)
		set = append(set, a)
	}
	require.True(t, isPushSignerSet(set),
		"a named agent-session-usage took the push signer's set for an attest")
}

// TestAPushCheckpointCarriesUsageOnlyWithItsCheckpoint: no usage record is
// built when the checkpoint is not.
func TestAPushCheckpointCarriesUsageOnlyWithItsCheckpoint(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	_, _, err := startHooked(t)
	require.NoError(t, err)
	_, err = buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionPush,
		func(context.Context, string, int) (*agentevent.Head, uint64, error) { return nil, 0, errors.New("503") }, nil)
	require.Error(t, err)
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionPush,
		func(context.Context, string, int) (*agentevent.Head, uint64, error) { return nil, 0, nil }, nil)
	require.NoError(t, err)
	defer p.resolve(collectionUnwritten)
	require.NotNil(t, p.usage)
	require.Equal(t, p.cp.TreeHead.Size, p.usage.TreeHead.Size)
	require.Equal(t, p.cp.TreeHead.Root, p.usage.TreeHead.Root)
	require.Equal(t, p.cp.Epoch, p.usage.Epoch)
	require.Equal(t, p.cp.Session.ID, p.usage.Session)
	require.Len(t, p.records(), 2)
}
