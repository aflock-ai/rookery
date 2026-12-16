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
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestATamperedKeptTotalIsRecounted: a kept count whose totals were edited,
// its head, offset and line count left as they were, is no base; the next
// checkpoint counts the log from its start and signs the recount, never the
// edited total.
func TestATamperedKeptTotalIsRecounted(t *testing.T) {
	for name, edit := range map[string]func(k *usageState){
		"a message's total": func(k *usageState) {
			k.Counter = json.RawMessage(bytes.Replace(k.Counter, []byte(`"input":3`), []byte(`"input":30000`), 1))
		},
		"the unreadable count": func(k *usageState) {
			k.Counter = json.RawMessage(bytes.Replace(k.Counter, []byte(`"claudeUnreadable":0`), []byte(`"claudeUnreadable":1`), 1))
		},
		"another session's entry": func(k *usageState) { k.Session = "00000000-0000-4000-8000-0000000000ff" },
	} {
		t.Run(name, func(t *testing.T) {
			path := sessionEnv(t, sessionTestPrincipal)
			_, _, err := startHooked(t)
			require.NoError(t, err)
			appendLine(t, path, assistantLine("m1", "1", "1")+assistantLine("m2", "3", "4"))
			checkpointUsage(t, collectionWritten)

			p, k := keptState(t)
			before := string(k.Counter)
			edit(&k)
			if name != "another session's entry" {
				require.NotEqual(t, before, string(k.Counter), "the edit changed nothing; the test would be vacuous")
			}
			b, err := json.Marshal(k)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, b, 0o600))

			appendLine(t, path, assistantLine("m3", "5", "6"))
			reads := countReads(t)
			got := checkpointUsage(t, collectionWritten)
			require.Equal(t, []readSpan{{0, 5}}, *reads, "a tampered kept count was resumed")
			requireSameCount(t, recount(t, path), got, name)
		})
	}
}

// TestACheckpointAtTheKeptHeadWritesNothing: checkpoints whose log has not
// grown since the kept head rewrite no kept count and sign the same usage;
// the first checkpoint, and one after new records, write it once each.
func TestACheckpointAtTheKeptHeadWritesNothing(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	_, _, err := startHooked(t)
	require.NoError(t, err)
	writes := 0
	prev := writeUsage
	writeUsage = func(p string, v any) error {
		writes++
		return prev(p, v)
	}
	t.Cleanup(func() { writeUsage = prev })

	appendLine(t, path, assistantLine("m1", "1", "1"))
	first := checkpointUsage(t, collectionWritten)
	require.Equal(t, 1, writes)
	const n = 5
	for range n {
		got := checkpointUsage(t, collectionWritten)
		require.Equal(t, first.Usage, got.Usage)
		require.Equal(t, first.TreeHead, got.TreeHead)
	}
	require.Equal(t, 1, writes, "%d checkpoints at the kept head rewrote the kept count", n)

	appendLine(t, path, assistantLine("m2", "1", "1"))
	checkpointUsage(t, collectionWritten)
	require.Equal(t, 2, writes, "a checkpoint after new records did not keep its count")
	checkpointUsage(t, collectionWritten)
	require.Equal(t, 2, writes)
}

// TestASumRecomputedUnderAnotherSaltIsRecounted: the sum is keyed by the
// session's salt, so an entry summed under any other key is no base, its
// fields untouched or a total edited; the next checkpoint counts from the
// start. An unkeyed hash would pass both and resume the entry.
func TestASumRecomputedUnderAnotherSaltIsRecounted(t *testing.T) {
	for name, edit := range map[string]func(k *usageState){
		"every field kept": func(*usageState) {},
		"a total edited": func(k *usageState) {
			k.Counter = json.RawMessage(bytes.Replace(k.Counter, []byte(`"input":3`), []byte(`"input":30000`), 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := sessionEnv(t, sessionTestPrincipal)
			_, _, err := startHooked(t)
			require.NoError(t, err)
			appendLine(t, path, assistantLine("m1", "1", "1")+assistantLine("m2", "3", "4"))
			checkpointUsage(t, collectionWritten)

			p, k := keptState(t)
			edit(&k)
			k.Sum, err = usageSum(bytes.Repeat([]byte{0x5a}, 32), k)
			require.NoError(t, err)
			b, err := json.Marshal(k)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, b, 0o600))

			appendLine(t, path, assistantLine("m3", "5", "6"))
			reads := countReads(t)
			got := checkpointUsage(t, collectionWritten)
			require.Equal(t, []readSpan{{0, 5}}, *reads, "an entry summed under another salt was resumed")
			requireSameCount(t, recount(t, path), got, name)
		})
	}
}
