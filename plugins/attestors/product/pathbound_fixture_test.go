// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package product

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// testdata/pathbound_v03_product_predicate.json was CAPTURED, not written: it
// is the product attestation (step "build") of a real collection signed by
// cilock in early August 2026, before #5559's content-only leaf reached that
// binary. Its leaf is sha256(path || 0x00 || rawDigest). It carries the same
// type URI and the same hashAlgorithm/construction labels as a content-only
// predicate, so nothing in it says which construction it used. The verifier
// refused every collection like it with "inline leaves reconstruct to root X
// but signed merkleRoot is Y".
const pathBoundProductFixture = "pathbound_v03_product_predicate.json"

func loadPathBoundProduct(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", pathBoundProductFixture))
	require.NoError(t, err)
	var generic map[string]any
	require.NoError(t, json.Unmarshal(raw, &generic))
	return generic
}

func decodeProduct(t *testing.T, generic map[string]any) *Attestor {
	t.Helper()
	data, err := json.Marshal(generic)
	require.NoError(t, err)
	var a Attestor
	require.NoError(t, json.Unmarshal(data, &a))
	return &a
}

func TestPathBoundProductFixtureVerifies(t *testing.T) {
	a := decodeProduct(t, loadPathBoundProduct(t))
	require.Len(t, a.Leaves(), 1)

	// Premise: the fixture really is path-bound, so this test cannot pass
	// against a content-only predicate by accident.
	lf := a.Leaves()[0]
	raw, err := hex.DecodeString(lf.FileDigest)
	require.NoError(t, err)
	contentOnly := sha256.Sum256(raw)
	require.NotEqual(t, hex.EncodeToString(contentOnly[:]), lf.LeafHash)

	require.NoError(t, a.VerifyInlineLeaves(), "genuine path-bound evidence must verify")
}

func TestPathBoundProductFixtureTamperRefused(t *testing.T) {
	t.Run("digest altered", func(t *testing.T) {
		g := loadPathBoundProduct(t)
		leaf := g["leaves"].([]any)[0].(map[string]any)
		leaf["fileDigest"] = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
		require.ErrorContains(t, decodeProduct(t, g).VerifyInlineLeaves(), "inline leaves reconstruct to root")
	})
	t.Run("path altered", func(t *testing.T) {
		g := loadPathBoundProduct(t)
		g["leaves"].([]any)[0].(map[string]any)["path"] = "cilock-evil"
		require.Error(t, decodeProduct(t, g).VerifyInlineLeaves())
	})
	t.Run("recorded leafHash from the other construction", func(t *testing.T) {
		g := loadPathBoundProduct(t)
		leaf := g["leaves"].([]any)[0].(map[string]any)
		raw, err := hex.DecodeString(leaf["fileDigest"].(string))
		require.NoError(t, err)
		contentOnly := sha256.Sum256(raw)
		leaf["leafHash"] = hex.EncodeToString(contentOnly[:])
		require.ErrorContains(t, decodeProduct(t, g).VerifyInlineLeaves(), "leafHash")
	})
}

// Today's producer output keeps verifying, and its recorded leafHash is the
// content-only pre-hash the verifier now cross-checks.
func TestContentOnlyProductStillVerifies(t *testing.T) {
	a := makeAttestor(t, map[string]string{"a.txt": "alpha", "b.txt": "bravo", "c.txt": "charlie"})
	data, err := json.Marshal(a)
	require.NoError(t, err)
	var b Attestor
	require.NoError(t, json.Unmarshal(data, &b))
	require.NoError(t, b.VerifyInlineLeaves())
}
