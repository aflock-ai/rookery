// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package inclusionproof

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"testing"

	"github.com/aflock-ai/rookery/attestation/merkle"
	"github.com/stretchr/testify/require"
)

// Inline leaves of a product/material v0.3 predicate were built two ways, and
// both label themselves hashAlgorithm=sha256, construction=RFC6962:
//
//	content-only (#5559, 2026-06-08 onward): leaf = sha256(rawDigest)
//	path-bound   (cilock before #5559):      leaf = sha256(path || 0x00 || rawDigest),
//	                                         leaves sorted by path
//
// Genuine path-bound evidence still sits in Archivista. VerifyInlineRoot must
// accept a signed root reproduced by EITHER construction, and must never let
// one leaf be read under both.

func pathBoundLeaf(path string, raw []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(path))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(raw)
	return h.Sum(nil)
}

func contentLeaf(raw []byte) []byte {
	s := sha256.Sum256(raw)
	return s[:]
}

func digestOf(s string) []byte {
	d := sha256.Sum256([]byte(s))
	return d[:]
}

func rootOf(t *testing.T, pre [][]byte) string {
	t.Helper()
	tree, err := merkle.NewTree(pre)
	require.NoError(t, err)
	return hex.EncodeToString(tree.Root())
}

// pathBoundFixture builds leaves exactly as the pre-#5559 producer did:
// sorted by path, recorded leafHash = path-bound pre-hash.
func pathBoundFixture(t *testing.T, files map[string]string) ([]InlineLeaf, string) {
	t.Helper()
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	leaves := make([]InlineLeaf, 0, len(paths))
	pre := make([][]byte, 0, len(paths))
	for _, p := range paths {
		raw := digestOf(files[p])
		lh := pathBoundLeaf(p, raw)
		leaves = append(leaves, InlineLeaf{Path: p, FileDigest: hex.EncodeToString(raw), LeafHash: hex.EncodeToString(lh)})
		pre = append(pre, lh)
	}
	return leaves, rootOf(t, pre)
}

// contentFixture builds leaves the way today's producer does (BuildSidecar).
func contentFixture(t *testing.T, files map[string]string) ([]InlineLeaf, string) {
	t.Helper()
	digests := make(map[string]string, len(files))
	for p, c := range files {
		digests[p] = hex.EncodeToString(digestOf(c))
	}
	side, err := BuildSidecar("test", digests)
	require.NoError(t, err)
	leaves := make([]InlineLeaf, 0, len(side.Leaves))
	for _, l := range side.Leaves {
		raw, _ := hex.DecodeString(l.FileDigest)
		leaves = append(leaves, InlineLeaf{Path: l.Path, FileDigest: l.FileDigest, LeafHash: hex.EncodeToString(contentLeaf(raw))})
	}
	return leaves, side.MerkleRoot
}

var threeFiles = map[string]string{"README.md": "readme", "cli/a.go": "package a", "cli/b.go": "package b"}

func TestVerifyInlineRoot_ContentOnlyAccepted(t *testing.T) {
	leaves, root := contentFixture(t, threeFiles)
	require.NoError(t, VerifyInlineRoot(leaves, root))
}

func TestVerifyInlineRoot_PathBoundAccepted(t *testing.T) {
	leaves, root := pathBoundFixture(t, threeFiles)
	require.NoError(t, VerifyInlineRoot(leaves, root))

	// Recorded leaf order is not trusted: the path-bound tree is always
	// rebuilt in path order, as the producer built it.
	rev := []InlineLeaf{leaves[2], leaves[0], leaves[1]}
	require.NoError(t, VerifyInlineRoot(rev, root))
}

// The single-leaf vector from a real refused collection (step "build",
// 2026-08 cilock): recorded leafHash and signed root reproduce only under the
// path-bound construction.
func TestVerifyInlineRoot_RecordedPathBoundVector(t *testing.T) {
	leaves := []InlineLeaf{{
		Path:       "cilock",
		FileDigest: "5f970b71f5d1b2968a3a7186cf7a75055fb4e32da381587985e44ec1308a29e7",
		LeafHash:   "7ed8802cb4cb443ebf2f910055b7ab2b106c0412459ee2cf7153bbc426b78120",
	}}
	require.NoError(t, VerifyInlineRoot(leaves, "dd2aa26dd403141af414772355d1482ff08b8e4abff2ee7336126f604397f9e2"))
}

func TestVerifyInlineRoot_PathBoundTamperedDigestRefused(t *testing.T) {
	leaves, root := pathBoundFixture(t, threeFiles)
	leaves[1].FileDigest = hex.EncodeToString(digestOf("evil"))
	leaves[1].LeafHash = hex.EncodeToString(pathBoundLeaf(leaves[1].Path, digestOf("evil")))
	err := VerifyInlineRoot(leaves, root)
	require.ErrorContains(t, err, "inline leaves reconstruct to root")
}

func TestVerifyInlineRoot_PathBoundTamperedPathRefused(t *testing.T) {
	leaves, root := pathBoundFixture(t, threeFiles)
	leaves[1].Path = "cli/evil.go"
	require.Error(t, VerifyInlineRoot(leaves, root))
}

// A tree whose leaves are built half one way and half the other matches
// neither full reconstruction.
func TestVerifyInlineRoot_MixedTreeRefused(t *testing.T) {
	leaves, _ := pathBoundFixture(t, threeFiles)
	pre := make([][]byte, len(leaves))
	for i, l := range leaves {
		raw, _ := hex.DecodeString(l.FileDigest)
		if i%2 == 0 {
			pre[i] = pathBoundLeaf(l.Path, raw)
		} else {
			pre[i] = contentLeaf(raw)
		}
		leaves[i].LeafHash = hex.EncodeToString(pre[i])
	}
	require.Error(t, VerifyInlineRoot(leaves, rootOf(t, pre)))
}

// The root matches one construction but some recorded leafHash values carry
// the other: no mixing within one attestation, in either direction.
func TestVerifyInlineRoot_MixedRecordedLeafHashRefused(t *testing.T) {
	t.Run("content root, one path-bound leafHash", func(t *testing.T) {
		leaves, root := contentFixture(t, threeFiles)
		raw, _ := hex.DecodeString(leaves[0].FileDigest)
		leaves[0].LeafHash = hex.EncodeToString(pathBoundLeaf(leaves[0].Path, raw))
		require.ErrorContains(t, VerifyInlineRoot(leaves, root), "leafHash")
	})
	t.Run("path-bound root, one content leafHash", func(t *testing.T) {
		leaves, root := pathBoundFixture(t, threeFiles)
		raw, _ := hex.DecodeString(leaves[2].FileDigest)
		leaves[2].LeafHash = hex.EncodeToString(contentLeaf(raw))
		require.ErrorContains(t, VerifyInlineRoot(leaves, root), "leafHash")
	})
	t.Run("absent leafHash is not checked", func(t *testing.T) {
		leaves, root := pathBoundFixture(t, threeFiles)
		for i := range leaves {
			leaves[i].LeafHash = ""
		}
		require.NoError(t, VerifyInlineRoot(leaves, root))
	})
}

// The confusion the length check exists for: a 34-byte "digest" equal to
// path || 0x00 || D hashes, under content-only, to exactly the path-bound leaf
// of (path, D). Without a fixed-length digest one preimage would be valid
// under both constructions. Every non-32-byte digest is refused, whichever
// construction the signed root was built with.
func TestVerifyInlineRoot_WrongDigestLengthRefusedUnderBoth(t *testing.T) {
	d := digestOf("x")
	confusable := append(append([]byte("a"), 0x00), d...) // 34 bytes
	require.Equal(t, pathBoundLeaf("a", d), contentLeaf(confusable), "test premise: the preimages coincide")

	for _, n := range []int{0, 20, 31, 33, 34, 48, 64} {
		raw := make([]byte, n)
		copy(raw, confusable)
		if n == 34 {
			raw = confusable
		}
		path := "f"
		t.Run(fmt.Sprintf("len=%d/content", n), func(t *testing.T) {
			root := rootOf(t, [][]byte{contentLeaf(raw)})
			err := VerifyInlineRoot([]InlineLeaf{{Path: path, FileDigest: hex.EncodeToString(raw)}}, root)
			require.ErrorContains(t, err, "file digest")
		})
		t.Run(fmt.Sprintf("len=%d/path-bound", n), func(t *testing.T) {
			root := rootOf(t, [][]byte{pathBoundLeaf(path, raw)})
			err := VerifyInlineRoot([]InlineLeaf{{Path: path, FileDigest: hex.EncodeToString(raw)}}, root)
			require.ErrorContains(t, err, "file digest")
		})
	}
}

func TestVerifyInlineRoot_NonHexDigestRefused(t *testing.T) {
	require.ErrorContains(t, VerifyInlineRoot([]InlineLeaf{{Path: "a", FileDigest: "zz"}}, "00"), "file digest")
}

func TestVerifyInlineRoot_EmptyIsNoop(t *testing.T) {
	require.NoError(t, VerifyInlineRoot(nil, ""))
}

// VerifyInlineRoot owns the distinct-paths guard (the callers keep theirs, for
// an earlier and more specific error). The content-only map keeps the LAST
// digest for a path, so with a repeated path an earlier leaf's digest is under
// no root: before the guard, this predicate verified.
func TestVerifyInlineRoot_DuplicatePathRefused(t *testing.T) {
	a := hex.EncodeToString(digestOf("first"))
	b := hex.EncodeToString(digestOf("second"))

	// Content-only: the signed root covers only the second leaf.
	side, err := BuildSidecar("test", map[string]string{"same.go": b})
	require.NoError(t, err)
	dup := []InlineLeaf{{Path: "same.go", FileDigest: a}, {Path: "same.go", FileDigest: b}}
	require.ErrorContains(t, VerifyInlineRoot(dup, side.MerkleRoot), "duplicate paths")

	// Path-bound: the order of equal paths is not defined by sort.Slice.
	root := rootOf(t, [][]byte{pathBoundLeaf("same.go", digestOf("first")), pathBoundLeaf("same.go", digestOf("second"))})
	require.ErrorContains(t, VerifyInlineRoot(dup, root), "duplicate paths")

	// Distinct paths are untouched.
	leaves, okRoot := contentFixture(t, threeFiles)
	require.NoError(t, VerifyInlineRoot(leaves, okRoot))
}
