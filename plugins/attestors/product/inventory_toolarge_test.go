// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package product

import (
	"crypto"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/stretchr/testify/require"
)

// A product set whose inventory would pass the 64 MiB ceiling is refused with
// a message that names the product count, the inventory size, the ceiling,
// what to change, and the guide section. Measured on a GitHub runner, a traced
// build of 380,395 short-path files hit this and printed only
// "attestor product failed: file inventory: invalid digest or byte count".
func TestOversizedProductInventoryIsRefusedByName(t *testing.T) {
	pad := strings.Repeat("d", 4000)
	const n = 17_000 // ~4 KiB per entry: about 66 MiB of inventory
	a := New(WithCompactInventory(0))
	a.products = make(map[string]attestation.Product, n)
	pairs := make([]productPair, 0, n)
	for i := range n {
		path := fmt.Sprintf("/build/%s/f%06d", pad, i)
		a.products[path] = attestation.Product{
			Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: fmt.Sprintf("%064x", i+1)},
		}
		pairs = append(pairs, productPair{normalized: path, originalKey: path})
	}
	a.TreeSize = n

	err := a.finishInventory(pairs)
	require.Error(t, err)

	var tooLarge *fileinventory.ErrTooLarge
	require.True(t, errors.As(err, &tooLarge), "the low-level cause stays inspectable: %v", err)

	msg := err.Error()
	require.NotContains(t, msg, "invalid digest")
	require.Contains(t, msg, fmt.Sprintf("%d products", n))
	require.Contains(t, msg, "64 MiB")
	require.Contains(t, msg, "--"+"attestor-product-exclude-glob")
	require.Contains(t, msg, "--"+"attestor-product-include-glob")
	require.Contains(t, msg, attestation.LargeBuildsCeilingsAnchor)
}
