// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package material

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	inclusionproof "github.com/aflock-ai/rookery/plugins/attestors/inclusion-proof"
)

var (
	_ attestation.InventoryExporter = (*Attestor)(nil)
	_ attestation.InventoryHydrator = (*Attestor)(nil)
)

// WithCompactInventory omits material details unless retention is requested;
// retained details always go to a detached inventory. Capture and the in-memory
// baseline are unchanged. This option does not upload.
func WithCompactInventory(retain bool) Option {
	return func(a *Attestor) {
		a.compactInventory, a.retainInventory, a.inlineBudgetSet = true, retain, false
	}
}

// WithInlineInventoryBytes retains every captured path, like products: the
// complete serialized predicate stays inline when it is at most inlineBytes and
// every path survives the inline leaves, and otherwise moves to a detached
// inventory. Nothing is omitted. Zero detaches any nonempty capture.
func WithInlineInventoryBytes(inlineBytes int) Option {
	return func(a *Attestor) {
		a.compactInventory, a.retainInventory, a.inlineBudgetSet = true, true, true
		a.inlineInventoryBytes = inlineBytes
	}
}

func (a *Attestor) InventoryReference() *fileinventory.Reference {
	if a.Inventory == nil {
		return nil
	}
	ref := *a.Inventory
	return &ref
}

func (a *Attestor) finishInventory() error {
	mode := a.captureMode
	if mode == "" {
		mode = "unknown"
	}
	entries := make([]fileinventory.Entry, 0, len(a.materials))
	for path, ds := range a.materials {
		// Match extractSha256's raw-content key, without dropping malformed
		// selected values or mutating the full capture baseline.
		if digest, selected := ds[cryptoutil.DigestValue{Hash: crypto.SHA256}]; selected {
			entries = append(entries, fileinventory.Entry{Path: path, FileDigest: digest})
		}
	}
	if !a.retainInventory {
		a.Inventory = fileinventory.NewOmitted("material", mode, len(entries))
		return a.Inventory.Validate("material")
	}
	if a.inlineBudgetSet {
		if a.inlineInventoryBytes < 0 {
			return fmt.Errorf("material: inventory inline byte budget cannot be negative")
		}
		fits, err := a.fitsInline(entries)
		if err != nil {
			return err
		}
		if fits {
			return nil
		}
	}
	ref, body, err := fileinventory.Encode("material", mode, entries)
	if err != nil {
		return err
	}
	if _, err := fileinventory.Verify(ref, body, "material", a.MerkleRoot, a.TreeSize); err != nil {
		return err
	}
	a.Inventory, a.inventoryBytes = ref, body
	return nil
}

func (a *Attestor) InventoryBytes() ([]byte, error) {
	if _, err := fileinventory.Verify(a.Inventory, a.inventoryBytes, "material", a.MerkleRoot, a.TreeSize); err != nil {
		return nil, err
	}
	return bytes.Clone(a.inventoryBytes), nil
}

func (a *Attestor) HydrateInventory(body []byte) error {
	if a.HashAlgorithmField != HashAlgorithm || a.ConstructionField != Construction {
		return fmt.Errorf("material: invalid inventory parent algorithms")
	}
	entries, err := fileinventory.Verify(a.Inventory, body, "material", a.MerkleRoot, a.TreeSize)
	if err != nil {
		return err
	}
	leaves := make([]MaterialLeaf, 0, len(entries))
	for _, e := range entries {
		raw, _ := hex.DecodeString(e.FileDigest)
		prehash := sha256.Sum256(raw)
		leaves = append(leaves, MaterialLeaf{Path: e.Path, FileDigest: e.FileDigest, LeafHash: hex.EncodeToString(prehash[:])})
	}
	if err := attestation.ValidateMaterialConflictLeaves(a.conflicts, leafPaths(leaves)); err != nil {
		return err
	}
	a.setLeaves(leaves)
	a.inventoryBytes = bytes.Clone(body)
	return nil
}

// fitsInline reports whether the complete inline predicate is within the budget
// and loses no path. The inline leaves collapse equal content to one leaf and
// store normalized paths, so equal content at several paths, or a path the
// normalization would rewrite, needs the detached inventory even when small.
func (a *Attestor) fitsInline(entries []fileinventory.Entry) (bool, error) {
	if a.inlineInventoryBytes == 0 || len(entries) != len(a.leaves) {
		return false, nil
	}
	for _, e := range entries {
		if inclusionproof.NormalizePath(e.Path) != e.Path {
			return false, nil
		}
	}
	inline, err := json.Marshal(a)
	if err != nil {
		return false, err
	}
	return len(inline) <= a.inlineInventoryBytes, nil
}

var _ attestation.SizeDetacher = (*Attestor)(nil)

// DetachForSize moves inline leaves into the detached material inventory
// because the collection carrying them is over the signing limit
// (attestation.SizeDetacher). Only an attestor that retains its details has an
// inventory to move them to.
func (a *Attestor) DetachForSize() (string, bool) {
	if !a.inlineBudgetSet || a.Inventory != nil || a.TreeSize == 0 {
		return "", false
	}
	saved := a.inlineInventoryBytes
	a.inlineInventoryBytes = 0
	err := a.finishInventory()
	a.inlineInventoryBytes = saved
	if err != nil || a.Inventory == nil {
		a.Inventory, a.inventoryBytes = nil, nil
		return "", false
	}
	return "material leaves", true
}
