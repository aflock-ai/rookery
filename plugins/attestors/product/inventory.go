// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package product

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/registry"
)

var (
	_ attestation.InventoryExporter = (*Attestor)(nil)
	_ attestation.InventoryHydrator = (*Attestor)(nil)
	_ attestation.CompanionExporter = (*Attestor)(nil)
	_ attestation.CompanionTyper    = (*Attestor)(nil)
)

// WithCompactInventory bounds the complete inline predicate in serialized bytes.
// Detachment retains every captured path without changing capture or upload.
func WithCompactInventory(inlineBytes int) Option {
	return func(a *Attestor) { a.compactInventory, a.inlineInventoryBytes = true, inlineBytes }
}

func (a *Attestor) InventoryReference() *fileinventory.Reference {
	if a.Inventory == nil {
		return nil
	}
	ref := *a.Inventory
	return &ref
}

func (a *Attestor) finishInventory(pairs []productPair) error {
	if a.inlineInventoryBytes < 0 {
		return fmt.Errorf("product: inventory inline byte budget cannot be negative")
	}
	if a.TreeSize == 0 {
		return nil
	}
	entries := make([]fileinventory.Entry, 0, len(pairs))
	paths := make(map[string]bool, len(pairs))
	lossy := false
	for _, p := range pairs {
		prod := a.products[p.originalKey]
		// Witness-only paths are not in the content commitment.
		if prod.Digest == nil {
			continue
		}
		entries = append(entries, fileinventory.Entry{
			Path:       p.originalKey,
			FileDigest: prod.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}],
			MIMEType:   prod.MimeType,
			Kind:       detectProductKind(p.normalized),
		})
		lossy = lossy || paths[p.normalized] || p.normalized != p.originalKey
		paths[p.normalized] = true
	}
	inline, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if !lossy && len(entries) == len(a.leaves) && len(inline) <= a.inlineInventoryBytes {
		return nil
	}
	mode := a.captureMode
	if mode == "" {
		mode = "unknown"
	}
	ref, body, err := fileinventory.Encode("product", mode, entries)
	if err != nil {
		var tooLarge *fileinventory.ErrTooLarge
		if errors.As(err, &tooLarge) {
			return inventoryTooLargeError(tooLarge)
		}
		return err
	}
	if _, err := fileinventory.Verify(ref, body, "product", a.MerkleRoot, a.TreeSize); err != nil {
		return err
	}
	a.Inventory, a.inventoryBytes = ref, body
	return nil
}

// inventoryTooLargeError explains a product set whose inventory would pass the
// 64 MiB file-inventory ceiling. Unlike the product count limit, this ceiling
// has no setting: it bounds what a verifier decodes. So the message says the
// numbers, that the run is refused, and what shrinks the set, and links the
// guide's non-configurable ceilings. The cause stays wrapped for errors.As.
func inventoryTooLargeError(e *fileinventory.ErrTooLarge) error {
	excludeFlag := "--" + registry.AttestorFlagName(Name, optExcludeGlob)
	includeFlag := "--" + registry.AttestorFlagName(Name, optIncludeGlob)
	return fmt.Errorf("product attestor: %d products need a %.1f MiB product inventory, over its 64 MiB ceiling; "+
		"the run is refused and no attestation is written.\n"+
		"  this ceiling is not configurable: record fewer products. Exclude the trees that hold them with %s, "+
		"select what the build ships with %s, or split the build into several cilock run steps.\n"+
		"  see %s\n  (%w)",
		e.Entries, float64(e.Bytes)/(1<<20), excludeFlag, includeFlag, attestation.LargeBuildsCeilingsAnchor, e)
}

func (a *Attestor) InventoryBytes() ([]byte, error) {
	if _, err := fileinventory.Verify(a.Inventory, a.inventoryBytes, "product", a.MerkleRoot, a.TreeSize); err != nil {
		return nil, err
	}
	return bytes.Clone(a.inventoryBytes), nil
}

// Companions exposes retained inventories to the workflow's companion signer.
func (a *Attestor) Companions() []attestation.Attestor {
	if a.Inventory == nil || a.Inventory.State != "detached" || len(a.inventoryBytes) == 0 {
		return nil
	}
	return []attestation.Attestor{attestation.NewInventoryCompanion("product", a.inventoryBytes)}
}

// CompanionTypes declares the companion predicate type without requiring a run.
func (a *Attestor) CompanionTypes() []string {
	return []string{fileinventory.Type}
}

func (a *Attestor) HydrateInventory(body []byte) error {
	if a.HashAlgorithmField != HashAlgorithm || a.ConstructionField != Construction {
		return fmt.Errorf("product: invalid inventory parent algorithms")
	}
	entries, err := fileinventory.Verify(a.Inventory, body, "product", a.MerkleRoot, a.TreeSize)
	if err != nil {
		return err
	}
	leaves := make([]ProductLeaf, 0, len(entries))
	products := make(map[string]attestation.Product, len(entries))
	for _, e := range entries {
		raw, _ := hex.DecodeString(e.FileDigest)
		prehash := sha256.Sum256(raw)
		leaves = append(leaves, ProductLeaf{Path: e.Path, FileDigest: e.FileDigest, LeafHash: hex.EncodeToString(prehash[:]), MimeType: e.MIMEType, Kind: e.Kind})
		products[e.Path] = attestation.Product{MimeType: e.MIMEType, Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: e.FileDigest}}
	}
	a.leaves, a.products, a.inventoryBytes = leaves, products, bytes.Clone(body)
	return nil
}

var _ attestation.SizeDetacher = (*Attestor)(nil)

// DetachForSize moves inline leaves into the detached product inventory
// because the collection carrying them is over the signing limit
// (attestation.SizeDetacher). Only a compact attestor has an inventory to
// move them to; a legacy one keeps its inline form.
func (a *Attestor) DetachForSize() (string, bool) {
	if !a.compactInventory || a.Inventory != nil || a.TreeSize == 0 {
		return "", false
	}
	saved := a.inlineInventoryBytes
	a.inlineInventoryBytes = 0
	err := a.finishInventory(a.treePairs)
	a.inlineInventoryBytes = saved
	if err != nil || a.Inventory == nil {
		a.Inventory, a.inventoryBytes = nil, nil
		return "", false
	}
	return "product leaves", true
}
