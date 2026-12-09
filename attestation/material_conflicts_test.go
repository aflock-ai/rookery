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
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/merkle"
	"github.com/stretchr/testify/require"
)

type conflictReporterTest interface {
	MaterialConflicts() map[string][]cryptoutil.DigestSet
}

// compactParent is a compact-inventory material or product parent whose
// inventory resolves, with an optional conflicts list.
func compactParent(t *testing.T, kind string, conflicts any) ([]byte, []byte) {
	t.Helper()
	digest := sha256.Sum256([]byte("artifact"))
	prehash := sha256.Sum256(digest[:])
	tree, err := merkle.NewTree([][]byte{prehash[:]})
	require.NoError(t, err)
	ref, body, err := fileinventory.Encode(kind, "trace", []fileinventory.Entry{{Path: "a", FileDigest: hex.EncodeToString(digest[:])}})
	require.NoError(t, err)
	m := map[string]any{"merkleRoot": hex.EncodeToString(tree.Root()), "treeSize": 1, "hashAlgorithm": "sha256", "construction": "RFC6962", "inventory": ref}
	if conflicts != nil {
		m["conflicts"] = conflicts
	}
	data, err := json.Marshal(m)
	require.NoError(t, err)
	return data, body
}

// A verifier built without the material plugin still reads a compact parent's
// signed conflicts, on either material type URI (design 8.1, 8.4).
func TestRawCompactMaterialCarriesConflicts(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	conflicts := []map[string]any{{"path": "src/A.java", "fileDigests": []string{a, b}, "source": "trace-readtap"}}
	for _, typ := range []string{"https://aflock.ai/attestations/material/v0.3", "https://aflock.ai/attestations/material/v0.4"} {
		t.Run(typ, func(t *testing.T) {
			data, body := compactParent(t, "material", conflicts)
			c := collectionWith(NewRawAttestation(typ, data))
			require.NoError(t, c.ResolveInventories(func(string) ([]byte, bool) { return body, true }, "material"))
			require.Len(t, c.Materials(), 1, "the compact inventory must resolve for %s", typ)
			cr, ok := c.Attestations[0].Attestation.(conflictReporterTest)
			require.True(t, ok, "%T does not report conflicts", c.Attestations[0].Attestation)
			got := cr.MaterialConflicts()["src/A.java"]
			require.Len(t, got, 2)
		})
	}
}

// Conflicts are a material concept: a product parent carrying the key, and a
// material parent carrying a malformed list, are both refused.
func TestRawCompactConflictsAreValidated(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	good := []map[string]any{{"path": "f", "fileDigests": []string{a, b}}}
	data, _ := compactParent(t, "product", good)
	require.Error(t, collectionWith(NewRawAttestation("https://aflock.ai/attestations/product/v0.3", data)).ResolveInventories(nil, ""))

	for name, bad := range map[string]any{
		"one digest": []map[string]any{{"path": "f", "fileDigests": []string{a}}},
		"unsorted":   []map[string]any{{"path": "f", "fileDigests": []string{b, a}}},
		"empty path": []map[string]any{{"path": "", "fileDigests": []string{a, b}}},
	} {
		t.Run(name, func(t *testing.T) {
			data, _ := compactParent(t, "material", bad)
			require.Error(t, collectionWith(NewRawAttestation(MaterialTypeV04, data)).ResolveInventories(nil, ""))
		})
	}
}

func TestCollectionMaterialConflictsAggregates(t *testing.T) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	one, _ := compactParent(t, "material", []map[string]any{{"path": "f", "fileDigests": []string{a, b}}})
	two, _ := compactParent(t, "material", []map[string]any{{"path": "f", "fileDigests": []string{b, c}}, {"path": "g", "fileDigests": []string{a, c}}})
	coll := &Collection{Name: "test", Attestations: []CollectionAttestation{
		{Type: MaterialTypeV04, Attestation: NewRawAttestation(MaterialTypeV04, one)},
		{Type: MaterialTypeV04, Attestation: NewRawAttestation(MaterialTypeV04, two)},
	}}
	require.NoError(t, coll.ResolveInventories(nil, ""))
	got := coll.MaterialConflicts()
	require.Len(t, got["f"], 4)
	require.Len(t, got["g"], 2)
	require.Nil(t, (&Collection{}).MaterialConflicts())
}

// The two explained sources are signed strings, so their spelling is wire
// format (#24999, design section 11): a near miss is class G.
func TestExplainedMaterialConflictSourceIsExact(t *testing.T) {
	for _, src := range []string{"trace-own-write", "trace-write-open"} {
		if !ExplainedMaterialConflictSource(src) {
			t.Errorf("%q is not explained", src)
		}
	}
	for _, src := range []string{"", "trace-readtap", "collector-open", "fanotify-open", "trace-own-write ", " trace-own-write",
		"Trace-Own-Write", "TRACE-WRITE-OPEN", "trace-own-write\x00", "own-write", "trace-write"} {
		if ExplainedMaterialConflictSource(src) {
			t.Errorf("%q is explained", src)
		}
	}
}
