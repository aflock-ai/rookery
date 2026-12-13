package evidenceseal

import (
	"crypto"
	_ "crypto/sha512" // registers SHA-384 for rfc6962.New

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// treeHash is RFC 6962 §2.1 hashing (0x00 leaf prefix, 0x01 node prefix) over
// SHA-384, so the tree's strength matches the P-384 / RSA-3072 signature over
// its root.
var treeHash = rfc6962.New(crypto.SHA384)

func hashLeaf(leaf []byte) []byte { return treeHash.HashLeaf(leaf) }

// treeRoot is RFC 6962 MTH over leaf hashes already computed with hashLeaf.
func treeRoot(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		return treeHash.EmptyRoot()
	case 1:
		return leaves[0]
	}
	k := split(len(leaves))
	return treeHash.HashChildren(treeRoot(leaves[:k]), treeRoot(leaves[k:]))
}

// inclusionProof is RFC 6962 §2.1.1 PATH(m, D[n]), ordered leaf to root.
func inclusionProof(leaves [][]byte, m int) [][]byte {
	if len(leaves) <= 1 {
		return nil
	}
	k := split(len(leaves))
	if m < k {
		return append(inclusionProof(leaves[:k], m), treeRoot(leaves[k:]))
	}
	return append(inclusionProof(leaves[k:], m-k), treeRoot(leaves[:k]))
}

// verifyInclusion checks a proof with transparency-dev's verifier, not ours, so
// a bug in the builder above cannot hide behind a matching bug here.
func verifyInclusion(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
	return proof.VerifyInclusion(treeHash, index, size, leafHash, path, root)
}

// split is the largest power of two strictly less than n (n >= 2).
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}
