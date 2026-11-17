// Copyright 2026 The Aflock Authors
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

// jade:ring local

package policy

import (
	"strconv"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/ast"
)

// The Ref walk of the strict missing-field check must answer exactly what the
// Node walk answers, over scalars, empty and nested containers, and chunked
// arrays.
func TestEveryBindingResolvesRefMatchesNode(t *testing.T) {
	docs := []string{
		`{"a":{"b":[1,2,{"c":3}]},"e":{},"f":[],"g":[{"x":1},{"x":2}],"h":[{"x":1},{}]}`,
		`{"a":5,"s":"str","n":null,"t":true,"arr":[[],[1],[{"k":1}]]}`,
		`[]`, `{}`, `7`,
	}
	refs := []string{
		`input.a`, `input.a.b[0]`, `input.a.b[2].c`, `input.a.b[3]`, `input.a.b[-1]`, `input.e[k]`,
		`input.f[i].x`, `input.g[i].x`, `input.h[i].x`, `input.g[_]`, `input.a[k]`, `input.a[k][j]`,
		`input.s.x`, `input.s[i]`, `input.arr[i][j]`, `input.arr[i][j].k`, `input[k]`, `input.n.x`, `input.t[0]`,
		`input.a.b[1.5]`,
	}
	for _, d := range docs {
		ev, err := NewTapeEvidence([]byte(d))
		if err != nil {
			t.Fatal(err)
		}
		te := ev.(*tapeEvidence)
		for _, r := range refs {
			ref := ast.MustParseRef(r)
			want := everyBindingResolvesNode(te.Node(), ref[1:])
			got := everyBindingResolvesRef(te.root(), ref[1:])
			if got != want {
				t.Errorf("doc %s ref %s: ref walk %v, node walk %v", d, r, got, want)
			}
		}
	}
}

// What the Ref walk saves in the strict missing-field check over a trace's
// process array, measured as allocations per walk on the same tape:
//   - an array below the chunking threshold (tapeChunkMinElems): the Ref walk
//     allocates nothing, the Node walk boxes a Node per step;
//   - a chunked array: both walks build one child tape per element (that is what
//     chunking is: an element is indexed only when a reader asks), about 8
//     allocations each, so the Ref walk saves only the boxing on top of that. It
//     is required to allocate fewer times than the Node walk, not a tenth as many.
func TestRefProbeAllocations(t *testing.T) {
	probe := func(t *testing.T, n int) (nodeAllocs, refAllocs float64) {
		t.Helper()
		var sb strings.Builder
		sb.WriteString(`{"processes":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`{"processid":` + strconv.Itoa(i) + `,"fileOps":{"writes":[{"path":"/w/a"}]}}`)
		}
		sb.WriteString(`]}`)
		ev, err := NewTapeEvidence([]byte(sb.String()))
		if err != nil {
			t.Fatal(err)
		}
		te := ev.(*tapeEvidence)
		rest := ast.MustParseRef("input.processes[i].fileOps.writes[j].path")[1:]
		node, root := te.Node(), te.root()
		if !everyBindingResolvesNode(node, rest) || !everyBindingResolvesRef(root, rest) {
			t.Fatal("the probe path does not resolve on both walks: the measurement would be meaningless")
		}
		nodeAllocs = testing.AllocsPerRun(5, func() { everyBindingResolvesNode(node, rest) })
		refAllocs = testing.AllocsPerRun(5, func() { everyBindingResolvesRef(root, rest) })
		t.Logf("%d processes: node walk %.0f allocs, ref walk %.0f allocs", n, nodeAllocs, refAllocs)
		return nodeAllocs, refAllocs
	}
	t.Run("below the chunking threshold", func(t *testing.T) {
		nodeAllocs, refAllocs := probe(t, tapeChunkMinElems/2)
		if nodeAllocs < 500 {
			t.Fatalf("the node walk allocated only %.0f times: the comparison no longer measures boxing", nodeAllocs)
		}
		if refAllocs != 0 {
			t.Errorf("the ref walk allocated %.0f times over an unchunked array, want 0", refAllocs)
		}
	})
	t.Run("chunked", func(t *testing.T) {
		nodeAllocs, refAllocs := probe(t, 4*tapeChunkMinElems)
		if refAllocs >= nodeAllocs {
			t.Errorf("the ref walk allocated %.0f times against %.0f for the node walk", refAllocs, nodeAllocs)
		}
	})
}
