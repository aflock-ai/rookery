// jade:ring local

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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
)

func leavesN(n int) []Hash {
	out := make([]Hash, n)
	for i := range out {
		out[i] = sha256.Sum256([]byte{byte(i), byte(i >> 8)})
	}
	return out
}

// TestTreeMatchesAnIndependentRFC6962Tree holds Root and ConsistencyProof
// equal to transparency-dev's reference tree for every size pair up to 70.
func TestTreeMatchesAnIndependentRFC6962Tree(t *testing.T) {
	const n = 70
	leaves := leavesN(n)
	ref := testonly.New(rfc6962.DefaultHasher)
	if got := HeadOf(nil); got.Root != hex.EncodeToString(rfc6962.DefaultHasher.EmptyRoot()) {
		t.Fatalf("empty root %s", got.Root)
	}
	for size := 1; size <= n; size++ {
		ref.Append(leaves[size-1][:])
		if r := Root(leaves[:size]); !bytes.Equal(r[:], ref.Hash()) {
			t.Fatalf("root of %d leaves differs from the reference", size)
		}
		for m := 0; m <= size; m++ {
			p, err := ConsistencyProof(leaves[:size], m)
			if err != nil {
				t.Fatal(err)
			}
			want, err := ref.ConsistencyProof(uint64(m), uint64(size))
			if err != nil {
				t.Fatalf("reference proof %d->%d: %v", m, size, err)
			}
			if len(p) != len(want) {
				t.Fatalf("proof %d->%d has %d hashes, reference %d", m, size, len(p), len(want))
			}
			for i := range p {
				if !bytes.Equal(p[i][:], want[i]) {
					t.Fatalf("proof %d->%d hash %d differs", m, size, i)
				}
			}
			if err := VerifyConsistency(HeadOf(leaves[:m]), HeadOf(leaves[:size]), p); err != nil {
				t.Fatalf("%d->%d: %v", m, size, err)
			}
		}
	}
}

// TestVerifyConsistencyRefusesEveryForgedDimension changes one dimension of
// an honest (prev, cur, proof) at a time; each must be refused.
func TestVerifyConsistencyRefusesEveryForgedDimension(t *testing.T) {
	leaves := leavesN(13)
	prev, cur := HeadOf(leaves[:5]), HeadOf(leaves)
	p, _ := ConsistencyProof(leaves, 5)
	forked := append(append([]Hash{}, leaves[:4]...), leavesN(30)[15:]...) // shares 4 leaves, then differs; 19 long
	flip := func(h []Hash, i int) []Hash { out := append([]Hash{}, h...); out[i][0] ^= 1; return out }
	tamperedRoot := []byte(cur.Root)
	if tamperedRoot[0] == '0' {
		tamperedRoot[0] = '1'
	} else {
		tamperedRoot[0] = '0'
	}
	cases := map[string]struct {
		prev, cur Head
		proof     []Hash
	}{
		"a proof hash flipped":            {prev, cur, flip(p, 0)},
		"the last proof hash flipped":     {prev, cur, flip(p, len(p)-1)},
		"a proof hash dropped":            {prev, cur, p[:len(p)-1]},
		"an empty proof":                  {prev, cur, nil},
		"the older head of a fork":        {HeadOf(forked[:5]), cur, p},
		"the newer root of another tree":  {prev, Head{cur.Size, HeadOf(forked[:13]).Root}, p},
		"a shrinking size":                {cur, prev, p},
		"an older size that lies":         {Head{4, prev.Root}, cur, p},
		"size 0 with a non-empty root":    {Head{0, cur.Root}, cur, nil},
		"equal sizes, different roots":    {cur, Head{cur.Size, prev.Root}, nil},
		"an uppercase root":               {prev, Head{cur.Size, strings.ToUpper(cur.Root)}, p},
		"a short root":                    {prev, Head{cur.Size, cur.Root[:62]}, p},
		"a root that is not hex":          {prev, Head{cur.Size, "zz" + cur.Root[2:]}, p},
		"a root changed in one character": {prev, Head{cur.Size, string(tamperedRoot)}, p},
	}
	for name, c := range cases {
		if err := VerifyConsistency(c.prev, c.cur, c.proof); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := VerifyConsistency(prev, cur, p); err != nil {
		t.Fatalf("the honest proof: %v", err)
	}
	if err := VerifyConsistency(HeadOf(leaves[:5]), HeadOf(forked[:13]), p); !errors.Is(err, ErrInconsistent) {
		t.Errorf("a fork after the older head: %v", err)
	}
}

func TestConsistencyProofRefusesASizeOutsideTheTree(t *testing.T) {
	for _, m := range []int{-1, 6} {
		if _, err := ConsistencyProof(leavesN(5), m); err == nil {
			t.Errorf("size %d of 5: no error", m)
		}
	}
}
