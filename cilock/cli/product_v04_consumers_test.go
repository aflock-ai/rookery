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

// jade:ring local

package cli

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	inclusionproof "github.com/aflock-ai/rookery/plugins/attestors/inclusion-proof"
	"github.com/stretchr/testify/require"
)

// #12498 step 2 (docs/design/planned/product-digest-provenance.md 4.2): the
// cilock consumers that match the product type exactly read product/v0.4 too,
// while producers still emit v0.3.

// The inclusion bridge resolves a file of a v0.4 tree as it does a v0.3 one.
func TestInclusionBridgeReadsProductV04(t *testing.T) {
	digests := multiLeafDigests()
	side, err := inclusionproof.BuildSidecar("product", digests)
	require.NoError(t, err)
	for _, typ := range []string{productTreeType, productTreeTypeV04} {
		env := collectionEnvelope(t, typ, digests, true, "")
		out := expandSubjectsWithInclusionProofs([]cryptoutil.DigestSet{subjectDigest(digApp2)}, []dsse.Envelope{env}, "", "")
		require.True(t, hasRoot(out, side.MerkleRoot), "%s: the tree root was not bridged", typ)
	}
}

// products-from reads the upstream step's product under either type, and a
// chain that mixes them (9.1 case 5): one upstream collection v0.3, one v0.4.
func TestProductsFromReadsProductV04(t *testing.T) {
	const (
		dA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		dB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	leaves := func(d ...string) map[string]any {
		ls := make([]any, 0, len(d))
		for _, x := range d {
			ls = append(ls, map[string]any{"path": "p-" + x[:1], "fileDigest": x, "digestSource": "close"})
		}
		return map[string]any{"leaves": ls}
	}
	steps := func(cols ...map[string]any) map[string]any {
		cs := make([]any, 0, len(cols))
		for _, c := range cols {
			cs = append(cs, map[string]any{"attestations": c})
		}
		return map[string]any{"build": map[string]any{"collections": cs}}
	}
	const param = `"build"`
	v04 := productTreeTypeV04

	require.NoError(t, evalRule(t, ruleProductsFrom, param, leaves(dA), steps(map[string]any{v04: leaves(dA)})))
	requireDenied(t, evalRule(t, ruleProductsFrom, param, leaves(dB), steps(map[string]any{v04: leaves(dA)})), "is not, by digest, a product of step build")

	mixed := steps(map[string]any{typeProduct: leaves(dA)}, map[string]any{v04: leaves(dB)})
	require.NoError(t, evalRule(t, ruleProductsFrom, param, leaves(dA, dB), mixed))

	// A v0.4 body that cannot be read is unreadable, whatever v0.3 beside it says.
	requireDenied(t, evalRule(t, ruleProductsFrom, param, leaves(dA),
		steps(map[string]any{typeProduct: leaves(dA), v04: map[string]any{"leaves": "nope"}})), "unreadable evidence")
	// A null v0.4 body is unreadable too, never a fall-through to v0.3.
	requireDenied(t, evalRule(t, ruleProductsFrom, param, leaves(dA),
		steps(map[string]any{typeProduct: leaves(dA), v04: nil})), "unreadable evidence")
	// A collection with neither type still reads as unreadable.
	requireDenied(t, evalRule(t, ruleProductsFrom, param, leaves(dA),
		steps(map[string]any{typeProduct: leaves(dA)}, map[string]any{"https://aflock.ai/attestations/product/v0.5": leaves(dA)})), "unreadable evidence")
}
