// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package agentevent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// The session log is an RFC 6962 Merkle tree over salted leaves
// (docs/design/planned/agent-sessions.md section 13.1): leaf_i is
// SHA-256(salt || 0x00 || line_i), and an interior node is
// SHA-256(0x01 || left || right). The leaves are computed by the transcript
// reader (transcript.go); this file only combines them.

// Hash is one leaf or node of the tree.
type Hash = [sha256.Size]byte

// Head is a tree head: how many leaves, and the root over them, lowercase hex.
type Head struct {
	Size uint64 `json:"size"`
	Root string `json:"root"`
}

// emptyRoot is MTH({}) = SHA-256 of the empty string (RFC 6962 section 2.1).
var emptyRoot = sha256.Sum256(nil)

func nodeHash(l, r Hash) Hash {
	var b [1 + 2*sha256.Size]byte
	b[0] = 0x01
	copy(b[1:], l[:])
	copy(b[1+sha256.Size:], r[:])
	return sha256.Sum256(b[:])
}

// split is the largest power of two smaller than n, for n > 1.
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// Root is MTH(leaves), RFC 6962 section 2.1.
func Root(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return emptyRoot
	case 1:
		return leaves[0]
	}
	k := split(len(leaves))
	return nodeHash(Root(leaves[:k]), Root(leaves[k:]))
}

// HeadOf is the head over leaves.
func HeadOf(leaves []Hash) Head {
	r := Root(leaves)
	return Head{Size: uint64(len(leaves)), Root: hex.EncodeToString(r[:])}
}

// ConsistencyProof is PROOF(m, leaves), RFC 6962 section 2.1.2: the hashes
// that show the head of leaves[:m] is a prefix of the head of leaves. It is
// empty for m = 0 and m = len(leaves).
func ConsistencyProof(leaves []Hash, m int) ([]Hash, error) {
	if m < 0 || m > len(leaves) {
		return nil, fmt.Errorf("consistency proof from size %d over %d leaves", m, len(leaves))
	}
	if m == 0 || m == len(leaves) {
		return nil, nil
	}
	return subproof(m, leaves, true), nil
}

func subproof(m int, d []Hash, complete bool) []Hash {
	n := len(d)
	if m == n {
		if complete {
			return nil
		}
		return []Hash{Root(d)}
	}
	k := split(n)
	if m <= k {
		return append(subproof(m, d[:k], complete), Root(d[k:]))
	}
	return append(subproof(m-k, d[k:], false), Root(d[:k]))
}

// ErrInconsistent is returned by VerifyConsistency when the newer head does
// not extend the older one.
var ErrInconsistent = errors.New("the newer tree head does not extend the older one")

// VerifyConsistency checks that cur extends prev under p. Every dimension of
// both heads is checked: a root that is not 32 bytes of hex is refused, a
// size that shrinks is refused, and a size-0 head must carry the empty root
// (the RFC 6962 verifier accepts any root at size 0). The proof does not
// pin cur.Size on its own: where two sizes share a proof shape (5 to 12 and 5
// to 13), the larger tree's root also verifies under the smaller size, and no
// later proof from that head establishes its size either. A caller that relies
// on a head's leaf count needs a signed checkpoint binding the size to the
// root, or recomputes the head from the records.
func VerifyConsistency(prev, cur Head, p []Hash) error {
	r1, err := decodeRoot(prev.Root)
	if err != nil {
		return err
	}
	r2, err := decodeRoot(cur.Root)
	if err != nil {
		return err
	}
	if prev.Size > cur.Size {
		return fmt.Errorf("%w: size %d after size %d", ErrInconsistent, cur.Size, prev.Size)
	}
	if prev.Size == 0 && r1 != emptyRoot {
		return fmt.Errorf("%w: a size-0 head with a root that is not the empty root", ErrInconsistent)
	}
	if cur.Size == 0 && r2 != emptyRoot {
		return fmt.Errorf("%w: a size-0 head with a root that is not the empty root", ErrInconsistent)
	}
	raw := make([][]byte, len(p))
	for i := range p {
		raw[i] = p[i][:]
	}
	if err := proof.VerifyConsistency(rfc6962.DefaultHasher, prev.Size, cur.Size, raw, r1[:], r2[:]); err != nil {
		return fmt.Errorf("%w: %w", ErrInconsistent, err)
	}
	return nil
}

func decodeRoot(s string) (Hash, error) {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(h) || hex.EncodeToString(b) != s {
		return h, fmt.Errorf("tree root %q is not 64 lowercase hex characters", s)
	}
	copy(h[:], b)
	return h, nil
}
