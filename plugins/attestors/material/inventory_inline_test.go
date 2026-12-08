// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

// jade:ring local

package material

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/stretchr/testify/require"
)

// inlineBytesOf is the serialized predicate size a budget is compared against.
func inlineBytesOf(t *testing.T, a *Attestor) int {
	t.Helper()
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	return len(raw)
}

func TestInlineMaterialInventoryFitsBudget(t *testing.T) {
	files := map[string]string{"a": "one", "b": "two", "c/d": "three"}
	legacy := makeMaterialAttestor(t, files)
	a := makeMaterialAttestor(t, files, WithInlineInventoryBytes(1<<20))
	require.Nil(t, a.InventoryReference(), "a capture inside the budget stays inline")
	require.Empty(t, a.Companions())
	require.True(t, a.HasInlineLeaves())
	require.Equal(t, legacy.MerkleRoot, a.MerkleRoot)
	require.Equal(t, legacy.TreeSize, a.TreeSize)
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	require.Equal(t, legacy.Leaves(), a.Leaves(), "inline carries the same v0.3 leaves")
	for _, absent := range []string{`"inventory"`, `"manifest"`, `"manifestUploaded"`} {
		require.NotContains(t, string(raw), absent)
	}
	require.Contains(t, string(raw), `"leaves":[`)
	require.NotContains(t, string(raw), `"omitted"`)
}

func mustMarshal(t *testing.T, a *Attestor) []byte {
	t.Helper()
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	return raw
}

func TestInlineMaterialInventoryBudgetBoundary(t *testing.T) {
	files := map[string]string{"a": "one", "b": "two"}
	size := inlineBytesOf(t, makeMaterialAttestor(t, files, WithInlineInventoryBytes(1<<20)))
	at := makeMaterialAttestor(t, files, WithInlineInventoryBytes(size))
	require.Nil(t, at.InventoryReference(), "exactly the budget is inline")
	over := makeMaterialAttestor(t, files, WithInlineInventoryBytes(size-1))
	require.NotNil(t, over.InventoryReference())
	require.Equal(t, "detached", over.InventoryReference().State, "one byte over the budget is a companion, never omitted")
	zero := makeMaterialAttestor(t, files, WithInlineInventoryBytes(0))
	require.Equal(t, "detached", zero.InventoryReference().State)
}

// The companion of an over-budget capture binds to the root the signed
// predicate commits to, holds every path, and a tampered copy is refused.
func TestInlineMaterialInventoryOverBudgetCompanion(t *testing.T) {
	files := map[string]string{"a": "one", "b": "two", "c/d": "three"}
	legacy := makeMaterialAttestor(t, files)
	a := makeMaterialAttestor(t, files, WithInlineInventoryBytes(1))
	ref := a.InventoryReference()
	require.Equal(t, "detached", ref.State)
	require.Equal(t, 3, ref.FileCount)
	require.Equal(t, legacy.MerkleRoot, a.MerkleRoot, "representation never changes the commitment")
	require.Len(t, a.Companions(), 1)
	body, err := a.InventoryBytes()
	require.NoError(t, err)
	entries, err := fileinventory.Verify(ref, body, "material", legacy.MerkleRoot, legacy.TreeSize)
	require.NoError(t, err, "the companion rebuilds the root the envelope commits to")
	require.Len(t, entries, 3)

	var decoded Attestor
	require.NoError(t, json.Unmarshal(mustMarshal(t, a), &decoded))
	for name, bad := range map[string][]byte{
		"path":   bytes.Replace(body, []byte(`"path":"a"`), []byte(`"path":"z"`), 1),
		"digest": bytes.Replace(body, []byte(digestOf(t, "one")), []byte(digestOf(t, "uno")), 1),
		"empty":  nil,
	} {
		require.Error(t, decoded.HydrateInventory(bad), name)
	}
	require.NoError(t, decoded.HydrateInventory(body))
	require.Len(t, decoded.Materials(), 3)
}

// Equal content at two paths collapses to one inline leaf, so it needs the
// companion even when it is tiny.
func TestInlineMaterialInventoryDuplicateContentDetaches(t *testing.T) {
	a := makeMaterialAttestor(t, map[string]string{"x": "same", "y": "same"}, WithInlineInventoryBytes(1<<20))
	ref := a.InventoryReference()
	require.NotNil(t, ref)
	require.Equal(t, "detached", ref.State)
	require.Equal(t, 2, ref.FileCount, "both paths are kept")
}

func TestInlineMaterialInventoryEmptyIsNotOmitted(t *testing.T) {
	a := makeMaterialAttestor(t, nil, WithInlineInventoryBytes(0))
	require.Nil(t, a.InventoryReference())
	raw := mustMarshal(t, a)
	require.Contains(t, string(raw), `"leaves":[]`)
	require.NotContains(t, string(raw), "omitted")
	require.Equal(t, raw, mustMarshal(t, makeMaterialAttestor(t, nil, WithCompactInventory(true))), "same empty commitment as the other compact modes")
}

func TestInlineMaterialInventoryNegativeBudgetRefused(t *testing.T) {
	a := New(WithInlineInventoryBytes(-1))
	a.materials = nil
	require.Error(t, a.finishInventory())
}

func TestInlineMaterialInventoryDetachForSize(t *testing.T) {
	files := map[string]string{"a": "one", "b": "two"}
	a := makeMaterialAttestor(t, files, WithInlineInventoryBytes(1<<20))
	require.Nil(t, a.InventoryReference())
	root, size := a.MerkleRoot, a.TreeSize
	moved, ok := a.DetachForSize()
	require.True(t, ok)
	require.True(t, strings.Contains(moved, "material"))
	require.Equal(t, "detached", a.InventoryReference().State)
	require.Equal(t, root, a.MerkleRoot)
	require.Equal(t, size, a.TreeSize)
	body, err := a.InventoryBytes()
	require.NoError(t, err)
	_, err = fileinventory.Verify(a.InventoryReference(), body, "material", root, size)
	require.NoError(t, err)
	require.Len(t, a.Companions(), 1)
	_, again := a.DetachForSize()
	require.False(t, again, "already detached")

	for name, other := range map[string]*Attestor{
		"legacy":   makeMaterialAttestor(t, files),
		"omitted":  makeMaterialAttestor(t, files, WithCompactInventory(false)),
		"detached": makeMaterialAttestor(t, files, WithCompactInventory(true)),
		"empty":    makeMaterialAttestor(t, nil, WithInlineInventoryBytes(1<<20)),
	} {
		before := mustMarshal(t, other)
		_, ok := other.DetachForSize()
		require.False(t, ok, name)
		require.Equal(t, before, mustMarshal(t, other), name)
	}
}

// A path normalization would rewrite cannot live in an inline leaf, so it
// detaches even with a generous budget, and the companion keeps the original.
func TestInlineMaterialInventoryRewrittenPathDetaches(t *testing.T) {
	a := makeMaterialAttestor(t, map[string]string{`a\b`: "one", "c": "two"}, WithInlineInventoryBytes(1<<20))
	ref := a.InventoryReference()
	require.NotNil(t, ref)
	require.Equal(t, "detached", ref.State)
	body, err := a.InventoryBytes()
	require.NoError(t, err)
	entries, err := fileinventory.Verify(ref, body, "material", a.MerkleRoot, a.TreeSize)
	require.NoError(t, err)
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	require.Contains(t, paths, `a\b`)
}
