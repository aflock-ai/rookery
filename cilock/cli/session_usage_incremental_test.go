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
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	agentsessionusage "github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage"
	"github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage/usagecount"
)

// recordsReader is usageRecords' signature.
type recordsReader = func(path string, salt []byte, leaves []agentevent.Hash, from, to uint64, offset int64) ([][]byte, int64, error)

// readSpan is one read the usage count made: records [from, to).
type readSpan struct{ from, to uint64 }

// countReads records every read of usageRecords for the test.
func countReads(t *testing.T) *[]readSpan {
	t.Helper()
	var spans []readSpan
	prev := usageRecords
	usageRecords = func(path string, salt []byte, leaves []agentevent.Hash, from, to uint64, offset int64) ([][]byte, int64, error) {
		spans = append(spans, readSpan{from, to})
		return prev(path, salt, leaves, from, to, offset)
	}
	t.Cleanup(func() { usageRecords = prev })
	return &spans
}

// checkpointUsage takes one checkpoint of the live session, as an action
// whose collection was written, and returns its usage record.
func checkpointUsage(t *testing.T, outcome collectionOutcome) *agentsessionusage.Attestor {
	t.Helper()
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun,
		func(context.Context, string, int) (*agentevent.Head, uint64, error) { return nil, 0, nil }, nil)
	require.NoError(t, err)
	p.resolve(outcome)
	require.NotNil(t, p.usage, "the checkpoint carries no usage")
	return p.usage
}

// recount is the usage of the whole transcript at path, counted from its
// start in one pass: what a checkpoint signed before counts were kept.
func recount(t *testing.T, path string) usagecount.Usage {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- test temp file
	require.NoError(t, err)
	lines := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	return usagecount.Count(usagecount.HarnessClaudeCode, lines)
}

func requireSameCount(t *testing.T, want usagecount.Usage, got *agentsessionusage.Attestor, msg string) {
	t.Helper()
	require.Equal(t, want.ByModel, got.Usage, msg)
	require.Equal(t, want.Responses, got.Responses, msg)
	require.Equal(t, want.Unreadable, got.Unreadable, msg)
	require.Equal(t, want.Source, got.Source, msg)
}

// TestACheckpointCountsOnlyTheRecordsSinceTheLast: each checkpoint reads the
// records added since the one before it and no others, so a session's reads
// over n checkpoints add up to its log once; and the count resumed from the
// kept head equals a recount of the whole log at every head, including a
// message whose lines straddle a checkpoint (its last line wins).
func TestACheckpointCountsOnlyTheRecordsSinceTheLast(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	_, _, err := startHooked(t)
	require.NoError(t, err)
	reads := countReads(t)

	// sessionEnv's two lines; nothing is kept before the first checkpoint, so
	// it counts from the start.
	size, kept := uint64(2), uint64(0)
	for i := range 6 {
		id := "m" + strconv.Itoa(i)
		// The message's first line now, its last line at the next checkpoint.
		lines := assistantLine(id, "1", "1") + `{"type":"user"}` + "\n"
		if i > 0 {
			lines = assistantLine("m"+strconv.Itoa(i-1), "2", strconv.Itoa(10*i)) + lines
		}
		if i == 3 {
			lines += assistantLine("bad", "1.5", "1")
		}
		appendLine(t, path, lines)
		before := len(*reads)
		got := checkpointUsage(t, collectionWritten)

		added := uint64(bytes.Count([]byte(lines), []byte("\n")))
		size += added
		require.Equal(t, []readSpan{{kept, size}}, (*reads)[before:], "checkpoint %d read more than its new records", i)
		kept = size
		require.Equal(t, size, got.TreeHead.Size)
		requireSameCount(t, recount(t, path), got, "a resumed count differs from a recount at checkpoint "+strconv.Itoa(i))
	}
	var total uint64
	for _, s := range *reads {
		total += s.to - s.from
	}
	require.Equal(t, size, total, "the session's checkpoints read its log more than once")

	// No new record: nothing is read and the count stands.
	before := len(*reads)
	got := checkpointUsage(t, collectionWritten)
	require.Empty(t, (*reads)[before:])
	requireSameCount(t, recount(t, path), got, "an unchanged log")
}

// keptState reads the session's kept count.
func keptState(t *testing.T) (string, usageState) {
	t.Helper()
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	p := usageStatePath(st, sessionTestHarness)
	b, err := os.ReadFile(p) // #nosec G304 -- test temp file
	require.NoError(t, err)
	var k usageState
	require.NoError(t, json.Unmarshal(b, &k))
	return p, k
}

// TestAKeptCountIsNeverAStaleBase: a kept count is a base only for the same
// session, epoch and a head the epoch's leaves extend, read from where its
// records end. A new epoch (a rewritten transcript, or a checkpoint whose
// outcome is unknown), a head that does not match, a counter that read
// another number of records, an offset off its records, or a kept count of
// another session is dropped, and the log is counted from its start; the
// result always equals a recount.
func TestAKeptCountIsNeverAStaleBase(t *testing.T) {
	tamper := map[string]func(k *usageState){
		"a head root the leaves do not have": func(k *usageState) { k.Head.Root = agentevent.HeadOf([]agentevent.Hash{{1}}).Root },
		"a head past the log":                func(k *usageState) { k.Head.Size += 100 },
		"another epoch":                      func(k *usageState) { k.Epoch++ },
		"another session":                    func(k *usageState) { k.Session = "00000000-0000-4000-8000-0000000000ff" },
		"a counter of another size": func(k *usageState) {
			c := usagecount.NewCounter(usagecount.HarnessClaudeCode)
			c.Add([][]byte{[]byte(assistantLine("forged", "999", "999"))})
			k.Counter, _ = json.Marshal(c)
		},
		"an unreadable counter": func(k *usageState) { k.Counter = json.RawMessage(`{"harness":"codex"}`) },
		// The head matches, so the read starts there and fails; the retry
		// counts from the start.
		"an offset off its records": func(k *usageState) { k.Offset-- },
	}
	for name, edit := range tamper {
		t.Run(name, func(t *testing.T) {
			path := sessionEnv(t, sessionTestPrincipal)
			_, _, err := startHooked(t)
			require.NoError(t, err)
			appendLine(t, path, assistantLine("m1", "1", "1")+assistantLine("m2", "3", "4"))
			checkpointUsage(t, collectionWritten)

			p, k := keptState(t)
			edit(&k)
			b, err := json.Marshal(k)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, b, 0o600))
			appendLine(t, path, assistantLine("m1", "5", "50"))
			reads := countReads(t)
			got := checkpointUsage(t, collectionWritten)
			require.Equal(t, readSpan{0, 5}, (*reads)[len(*reads)-1], "the count did not start over")
			requireSameCount(t, recount(t, path), got, name)
		})
	}

	t.Run("a rewritten transcript", func(t *testing.T) {
		path := sessionEnv(t, sessionTestPrincipal)
		_, _, err := startHooked(t)
		require.NoError(t, err)
		appendLine(t, path, assistantLine("m1", "1", "1")+assistantLine("m2", "3", "4"))
		first := checkpointUsage(t, collectionWritten)
		// The same number of lines, other bytes: a new epoch, never an add.
		require.NoError(t, os.WriteFile(path, []byte("{\"a\":1}\n"+assistantLine("m9", "7", "7")+assistantLine("m2", "3", "4")+assistantLine("m3", "1", "1")), 0o600))
		reads := countReads(t)
		got := checkpointUsage(t, collectionWritten)
		require.Equal(t, first.Epoch+1, got.Epoch)
		require.Equal(t, []readSpan{{0, 4}}, *reads)
		requireSameCount(t, recount(t, path), got, "after a rewrite")
	})

	t.Run("a checkpoint whose outcome is unknown", func(t *testing.T) {
		path := sessionEnv(t, sessionTestPrincipal)
		_, _, err := startHooked(t)
		require.NoError(t, err)
		appendLine(t, path, assistantLine("m1", "1", "1"))
		first := checkpointUsage(t, collectionUnknown)
		appendLine(t, path, assistantLine("m2", "1", "1"))
		reads := countReads(t)
		got := checkpointUsage(t, collectionWritten)
		require.Equal(t, first.Epoch+1, got.Epoch)
		require.Equal(t, []readSpan{{0, 4}}, *reads)
		requireSameCount(t, recount(t, path), got, "after an unknown outcome")
	})
}
