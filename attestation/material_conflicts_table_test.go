// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package attestation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/merkle"
	"github.com/stretchr/testify/require"
)

// materialConflictTablePath is the shared material/v0.4 conflict table every
// reader runs: this verifier, the platform's ingest parser and its web viewer.
// The platform keeps a byte-identical copy and a test that fails when the two
// diverge (#14162).
const materialConflictTablePath = "testdata/material-v04-conflicts.json"

type materialConflictTableCase struct {
	Name      string          `json:"name"`
	Conflicts json.RawMessage `json:"conflicts"`
}

type materialConflictTable struct {
	Body struct {
		Leaves []struct {
			Path       string `json:"path"`
			FileDigest string `json:"fileDigest"`
		} `json:"leaves"`
	} `json:"body"`
	Accepted []materialConflictTableCase `json:"accepted"`
	Refused  []materialConflictTableCase `json:"refused"`
}

func readMaterialConflictTable(t *testing.T) materialConflictTable {
	t.Helper()
	raw, err := os.ReadFile(materialConflictTablePath)
	require.NoError(t, err)
	var table materialConflictTable
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Accepted)
	require.GreaterOrEqual(t, len(table.Refused), 12, "%s shrank", materialConflictTablePath)
	return table
}

// A verifier built without the material plugin decodes a compact parent
// carrying the table's leaves, and must agree with the table on every case.
func TestRawCompactMaterialAgreesWithSharedConflictTable(t *testing.T) {
	table := readMaterialConflictTable(t)
	entries := make([]fileinventory.Entry, 0, len(table.Body.Leaves))
	digests := make([]string, 0, len(table.Body.Leaves))
	for _, l := range table.Body.Leaves {
		entries = append(entries, fileinventory.Entry{Path: l.Path, FileDigest: l.FileDigest})
		digests = append(digests, l.FileDigest)
	}
	// The inventory root commits to the sorted file digests (fileinventory.Verify).
	sort.Strings(digests)
	leafHashes := make([][]byte, 0, len(digests))
	for _, d := range digests {
		raw, err := hex.DecodeString(d)
		require.NoError(t, err)
		h := sha256.Sum256(raw)
		leafHashes = append(leafHashes, h[:])
	}
	tree, err := merkle.NewTree(leafHashes)
	require.NoError(t, err)
	ref, body, err := fileinventory.Encode("material", "trace", entries)
	require.NoError(t, err)
	parent := func(conflicts json.RawMessage) []byte {
		data, err := json.Marshal(map[string]any{
			"merkleRoot": hex.EncodeToString(tree.Root()), "treeSize": len(entries),
			"hashAlgorithm": "sha256", "construction": "RFC6962", "inventory": ref, "conflicts": conflicts,
		})
		require.NoError(t, err)
		return data
	}
	lookup := func(string) ([]byte, bool) { return body, true }
	for _, typ := range []string{"https://aflock.ai/attestations/material/v0.3", MaterialTypeV04} {
		for _, c := range table.Refused {
			t.Run(typ+"/refused/"+c.Name, func(t *testing.T) {
				require.Error(t, collectionWith(NewRawAttestation(typ, parent(c.Conflicts))).ResolveInventories(lookup, "material"))
			})
		}
		for _, c := range table.Accepted {
			t.Run(typ+"/accepted/"+c.Name, func(t *testing.T) {
				coll := collectionWith(NewRawAttestation(typ, parent(c.Conflicts)))
				require.NoError(t, coll.ResolveInventories(lookup, "material"))
				require.Len(t, coll.Materials(), len(entries))
				var want []MaterialConflict
				require.NoError(t, json.Unmarshal(c.Conflicts, &want))
				require.Len(t, coll.MaterialConflicts(), len(want))
			})
		}
	}
}
