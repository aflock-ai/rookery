// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package material

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// testdata/pathbound_v03_material_predicate.json was CAPTURED, not written:
// the material attestation (step "source-git", 128 leaves) of a real
// collection signed by cilock in early August 2026, before #5559's
// content-only leaf reached that binary. Each leaf is
// sha256(path || 0x00 || rawDigest), leaves sorted by path. Same type URI and
// the same hashAlgorithm/construction labels as a content-only predicate.
const pathBoundMaterialFixture = "pathbound_v03_material_predicate.json"

func loadPathBoundMaterial(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", pathBoundMaterialFixture))
	require.NoError(t, err)
	var generic map[string]any
	require.NoError(t, json.Unmarshal(raw, &generic))
	return generic
}

func decodeMaterial(t *testing.T, generic map[string]any) *Attestor {
	t.Helper()
	data, err := json.Marshal(generic)
	require.NoError(t, err)
	var a Attestor
	require.NoError(t, json.Unmarshal(data, &a))
	return &a
}

func TestPathBoundMaterialFixtureVerifies(t *testing.T) {
	a := decodeMaterial(t, loadPathBoundMaterial(t))
	require.Len(t, a.Leaves(), 128)
	for _, lf := range a.Leaves() {
		raw, err := hex.DecodeString(lf.FileDigest)
		require.NoError(t, err)
		contentOnly := sha256.Sum256(raw)
		require.NotEqual(t, hex.EncodeToString(contentOnly[:]), lf.LeafHash, "fixture premise: path-bound leaves")
	}
	require.NoError(t, a.VerifyInlineLeaves(), "genuine path-bound evidence must verify")
	require.Len(t, a.Materials(), 128)
}

func TestPathBoundMaterialFixtureTamperRefused(t *testing.T) {
	t.Run("one digest altered", func(t *testing.T) {
		g := loadPathBoundMaterial(t)
		g["leaves"].([]any)[57].(map[string]any)["fileDigest"] = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
		require.ErrorContains(t, decodeMaterial(t, g).VerifyInlineLeaves(), "inline leaves reconstruct to root")
	})
	t.Run("one leaf dropped", func(t *testing.T) {
		g := loadPathBoundMaterial(t)
		ls := g["leaves"].([]any)
		g["leaves"] = append(ls[:10:10], ls[11:]...)
		require.Error(t, decodeMaterial(t, g).VerifyInlineLeaves())
	})
	t.Run("one recorded leafHash from the other construction", func(t *testing.T) {
		g := loadPathBoundMaterial(t)
		leaf := g["leaves"].([]any)[3].(map[string]any)
		raw, err := hex.DecodeString(leaf["fileDigest"].(string))
		require.NoError(t, err)
		contentOnly := sha256.Sum256(raw)
		leaf["leafHash"] = hex.EncodeToString(contentOnly[:])
		require.ErrorContains(t, decodeMaterial(t, g).VerifyInlineLeaves(), "leafHash")
	})
	t.Run("short digest", func(t *testing.T) {
		g := loadPathBoundMaterial(t)
		g["leaves"].([]any)[0].(map[string]any)["fileDigest"] = "598a3b902730f322491b5bedb2dd8e6300d296d6020688f7b9855066c72485"
		require.ErrorContains(t, decodeMaterial(t, g).VerifyInlineLeaves(), "file digest")
	})
}
