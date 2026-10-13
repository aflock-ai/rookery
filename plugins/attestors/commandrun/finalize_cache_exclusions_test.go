// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cacheExcludingAttestor stands in for the product attestor: it
// reports how many traced writes its cache patterns removed. The real
// one lives in a package that imports this one, so Finalize finds it
// by interface and this test only needs the interface.
type cacheExcludingAttestor struct {
	n         int
	byPattern map[string]int
}

func (*cacheExcludingAttestor) Name() string                                 { return "fake-product" }
func (*cacheExcludingAttestor) Type() string                                 { return "test/fake-product" }
func (*cacheExcludingAttestor) RunType() attestation.RunType                 { return attestation.ProductRunType }
func (*cacheExcludingAttestor) Attest(*attestation.AttestationContext) error { return nil }
func (*cacheExcludingAttestor) Schema() *jsonschema.Schema                   { return nil }
func (a *cacheExcludingAttestor) CacheExcludedProducts() (int, map[string]int) {
	return a.n, a.byPattern
}

func finalizeWith(t *testing.T, fake *cacheExcludingAttestor) *TraceSummary {
	t.Helper()
	ctx, err := attestation.NewContext("finalize-cache", []attestation.Attestor{fake})
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	rc := &CommandRun{Summary: &TraceSummary{}}
	require.NoError(t, rc.Finalize(ctx))
	return rc.Summary
}

// TestFinalize_RecordsProductCacheExclusions: the count and the
// per-pattern breakdown land in the summary diagnostics and survive
// the JSON round trip a verifier reads.
func TestFinalize_RecordsProductCacheExclusions(t *testing.T) {
	summary := finalizeWith(t, &cacheExcludingAttestor{
		n:         302,
		byPattern: map[string]int{"/var/tmp/**": 300, "**/CMakeFiles/**": 2},
	})
	assert.Equal(t, uint64(302), summary.Diagnostics.ProductsExcludedAsCache)
	assert.Equal(t, map[string]uint64{"/var/tmp/**": 300, "**/CMakeFiles/**": 2},
		summary.Diagnostics.ProductsExcludedByPattern)

	raw, err := json.Marshal(summary)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"productsExcludedAsCache":302`)
	assert.Contains(t, string(raw), `"/var/tmp/**":300`)
}

// TestFinalize_OmitsZeroCacheExclusions: nothing excluded, nothing
// on the wire. The fields must not appear as 0 / {} in every
// attestation that had no cache writes.
func TestFinalize_OmitsZeroCacheExclusions(t *testing.T) {
	summary := finalizeWith(t, &cacheExcludingAttestor{})
	assert.Zero(t, summary.Diagnostics.ProductsExcludedAsCache)
	assert.Nil(t, summary.Diagnostics.ProductsExcludedByPattern)
	raw, err := json.Marshal(summary)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "productsExcluded")
}
