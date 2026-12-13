// jade:ring local

package evidenceseal

import (
	"bytes"
	"crypto"
	"fmt"
	"testing"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

func testLeafHashes(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = hashLeaf([]byte(fmt.Sprintf("leaf-%d", i)))
	}
	return out
}

// Every proof this package builds must verify under an independent RFC 6962
// implementation, at every size up to a few non-powers of two.
func TestInclusionProofsVerifyUnderTransparencyDev(t *testing.T) {
	h := rfc6962.New(crypto.SHA384)
	for n := 1; n <= 70; n++ {
		leaves := testLeafHashes(n)
		root := treeRoot(leaves)
		for i := range leaves {
			p := inclusionProof(leaves, i)
			if err := proof.VerifyInclusion(h, uint64(i), uint64(n), leaves[i], p, root); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
		}
	}
}

func TestLeafHashIsRFC6962OverSHA384(t *testing.T) {
	got := hashLeaf([]byte("x"))
	want := rfc6962.New(crypto.SHA384).HashLeaf([]byte("x"))
	if !bytes.Equal(got, want) || len(got) != 48 {
		t.Fatalf("leaf hash %x, want %x", got, want)
	}
}

func TestEmptyTreeRootIsHashOfEmpty(t *testing.T) {
	want := rfc6962.New(crypto.SHA384).EmptyRoot()
	if !bytes.Equal(treeRoot(nil), want) {
		t.Fatal("empty root mismatch")
	}
}

// A proof for one leaf must not verify for another leaf or another index.
func TestInclusionProofRejectsWrongLeafAndIndex(t *testing.T) {
	leaves := testLeafHashes(13)
	root := treeRoot(leaves)
	p := inclusionProof(leaves, 5)
	if err := verifyInclusion(leaves[6], 5, 13, p, root); err == nil {
		t.Fatal("wrong leaf verified")
	}
	if err := verifyInclusion(leaves[5], 4, 13, p, root); err == nil {
		t.Fatal("wrong index verified")
	}
	// Size is NOT always bound by the path: index 5 at sizes 13 and 14 has the
	// same shape. The verifier therefore takes size from the signed checkpoint,
	// never from the proof (TestVerifyTakesSizeFromCheckpoint).
	if err := verifyInclusion(leaves[5], 5, 32, p, root); err == nil {
		t.Fatal("wrong-shape size verified")
	}
	if err := verifyInclusion(leaves[5], 5, 13, p, root); err != nil {
		t.Fatalf("right proof refused: %v", err)
	}
}
