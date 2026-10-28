// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package product

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// Under the inline budget a compact attestor keeps its leaves inline; when the
// collection is over the signing limit it moves them into the inventory,
// keeping the same tree.
func TestDetachForSizeMovesInlineLeavesIntoTheInventory(t *testing.T) {
	a := New(WithCompactInventory(1 << 20))
	SetProductsForTesting(a, productSet(t, map[string]int{"dist": 40}))
	require.NoError(t, a.buildTree())
	require.Nil(t, a.Inventory, "precondition: 40 leaves fit the inline budget")
	root := a.MerkleRoot

	what, ok := a.DetachForSize()
	require.True(t, ok)
	require.NotEmpty(t, what)
	require.NotNil(t, a.Inventory)
	require.Equal(t, 40, a.Inventory.FileCount)
	require.Equal(t, root, a.MerkleRoot, "the tree does not change, only where its leaves live")
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	require.NotContains(t, string(raw), `"leaves"`)
	require.Len(t, a.Companions(), 1)

	_, again := a.DetachForSize()
	require.False(t, again, "already detached: nothing more to move")
}

func TestDetachForSizeLeavesALegacyAttestorAlone(t *testing.T) {
	a := New()
	SetProductsForTesting(a, productSet(t, map[string]int{"dist": 40}))
	require.NoError(t, a.buildTree())
	_, ok := a.DetachForSize()
	require.False(t, ok, "no inventory to move to without the compact profile")
	require.Nil(t, a.Inventory)
}
