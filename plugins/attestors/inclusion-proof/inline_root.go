// Copyright 2026 TestifySec, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package inclusionproof

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation/merkle"
)

// InlineLeaf is one signed inline leaf of a product or material v0.3
// predicate, as recorded. LeafHash is the producer's recorded pre-hash; empty
// means the predicate did not record one.
type InlineLeaf struct {
	Path       string
	FileDigest string
	LeafHash   string
}

// VerifyInlineRoot checks that inline leaves reconstruct to the signed
// merkleRoot under one of the two leaf constructions cilock has signed under
// the same type URI and the same hashAlgorithm/construction labels:
//
//   - content-only (today, since #5559): leaf = sha256(rawDigest), leaves
//     deduplicated and sorted by digest (BuildSidecar);
//   - path-bound (cilock before #5559, still in Archivista):
//     leaf = sha256(path || 0x00 || rawDigest), leaves sorted by path.
//
// Nothing in a predicate says which one it used, so both are tried. That is
// sound only because the two cannot be confused:
//
//   - Every raw digest must decode to exactly sha256.Size bytes, checked here
//     before either construction runs. A content-only leaf preimage is then
//     exactly 32 bytes and a path-bound one is len(path)+1+32 >= 34 bytes
//     (path non-empty), so no single preimage is valid under both. Without
//     the length check a 34-byte "digest" of "a\x00"||D would hash, as a
//     content-only leaf, to the path-bound leaf of ("a", D).
//   - The whole attestation uses ONE construction: the root must match it and
//     every recorded LeafHash must equal that construction's pre-hash. A
//     predicate mixing the two is refused.
//
// The producer is unchanged and emits content-only only. Callers enforce the
// MaxLeaves cap before calling; duplicate paths are refused here too.
func VerifyInlineRoot(leaves []InlineLeaf, signedRoot string) error {
	if len(leaves) == 0 {
		return nil
	}
	if len(leaves) > MaxLeaves {
		return fmt.Errorf("inline leaves %d exceeds MaxLeaves=%d", len(leaves), MaxLeaves)
	}
	raws := make([][]byte, len(leaves))
	digests := make(map[string]string, len(leaves))
	for i, lf := range leaves {
		raw, err := hex.DecodeString(lf.FileDigest)
		if err != nil {
			return fmt.Errorf("leaf %q: file digest is not hex: %w", lf.Path, err)
		}
		if len(raw) != sha256.Size {
			return fmt.Errorf("leaf %q: file digest decodes to %d bytes, want %d", lf.Path, len(raw), sha256.Size)
		}
		raws[i] = raw
		digests[lf.Path] = lf.FileDigest
	}
	// The path-to-digest map keeps the last digest for a repeated path, which
	// would hide the earlier leaf from the content-only root, and sort.Slice
	// does not define the order of equal paths for the path-bound one. Refuse
	// here so no caller can skip the guard.
	if len(digests) != len(leaves) {
		return fmt.Errorf("inline leaves contain duplicate paths (%d leaves, %d distinct paths)", len(leaves), len(digests))
	}

	side, err := BuildSidecar("inline", digests)
	if err != nil {
		return fmt.Errorf("reconstruct inline leaves: %w", err)
	}
	if side.MerkleRoot == signedRoot {
		return checkRecordedLeafHashes(leaves, raws, "content-only", func(_ string, raw []byte) []byte {
			h := sha256.Sum256(raw)
			return h[:]
		})
	}

	legacyRoot, err := pathBoundRoot(leaves, raws)
	if err == nil && legacyRoot == signedRoot {
		return checkRecordedLeafHashes(leaves, raws, "path-bound", pathBoundLeafHash)
	}
	return fmt.Errorf("inline leaves reconstruct to root %s but signed merkleRoot is %s", side.MerkleRoot, signedRoot)
}

// pathBoundLeafHash is the pre-#5559 leaf: sha256(path || 0x00 || rawDigest).
// Verify-only; nothing produces it any more.
func pathBoundLeafHash(path string, raw []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(path))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(raw)
	return h.Sum(nil)
}

// pathBoundRoot rebuilds the pre-#5559 tree: one leaf per path, sorted by
// path (sort.Strings, as that BuildSidecar did), no digest dedup.
func pathBoundRoot(leaves []InlineLeaf, raws [][]byte) (string, error) {
	idx := make([]int, len(leaves))
	for i := range idx {
		if leaves[i].Path == "" {
			return "", errors.New("path-bound leaf with empty path")
		}
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return leaves[idx[a]].Path < leaves[idx[b]].Path })
	pre := make([][]byte, len(idx))
	for k, i := range idx {
		pre[k] = pathBoundLeafHash(leaves[i].Path, raws[i])
	}
	tree, err := merkle.NewTree(pre)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(tree.Root()), nil
}

func checkRecordedLeafHashes(leaves []InlineLeaf, raws [][]byte, name string, leafHash func(string, []byte) []byte) error {
	for i, lf := range leaves {
		if lf.LeafHash == "" {
			continue
		}
		if want := hex.EncodeToString(leafHash(lf.Path, raws[i])); !strings.EqualFold(lf.LeafHash, want) {
			return fmt.Errorf("leaf %q: recorded leafHash %s is not the %s leaf %s the signed root was built from", lf.Path, lf.LeafHash, name, want)
		}
	}
	return nil
}
