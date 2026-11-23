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

// everyProductExcludingAttestor adds the product attestor's answer to "did the
// cache patterns leave no product".
type everyProductExcludingAttestor struct {
	cacheExcludingAttestor
	removedAll bool
}

func (a *everyProductExcludingAttestor) CacheRemovedEveryProduct() bool { return a.removedAll }

func finalizeWithCoverage(t *testing.T, fake attestation.Attestor) *TraceSummary {
	t.Helper()
	ctx, err := attestation.NewContext("finalize-cache-gap", []attestation.Attestor{fake})
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	rc := &CommandRun{
		Summary:              &TraceSummary{Coverage: &TraceCoverage{Tracer: TraceBackendPtrace, Complete: true}},
		resolvedTraceBackend: TraceBackendPtrace,
	}
	require.NoError(t, rc.Finalize(ctx))
	return rc.Summary
}

func hasGap(c *TraceCoverage, kind string) bool {
	for _, g := range c.Gaps {
		if g.Kind == kind {
			return true
		}
	}
	return false
}

// TestFinalize_CacheRemovedEveryProductIsACoverageGap: when the product
// attestor says the cache patterns removed every candidate, the summary names
// the gap with the excluded count, in the products dimension (#15864).
func TestFinalize_CacheRemovedEveryProductIsACoverageGap(t *testing.T) {
	summary := finalizeWithCoverage(t, &everyProductExcludingAttestor{
		cacheExcludingAttestor: cacheExcludingAttestor{n: 12, byPattern: map[string]int{"**/__pycache__/**": 12}},
		removedAll:             true,
	})
	assert.True(t, summary.Diagnostics.ProductsAllExcludedAsCache)
	require.True(t, hasGap(summary.Coverage, GapProductsExcludedByCachePattern), "gaps: %+v", summary.Coverage.Gaps)
	assert.False(t, summary.Coverage.Complete)
	assert.False(t, summary.Coverage.Dimensions.Products.Complete)
	assert.NotContains(t, summary.Coverage.Dimensions.Files.Gaps, GapProductsExcludedByCachePattern)
	assert.Contains(t, summary.Coverage.Dimensions.Products.Gaps, GapProductsExcludedByCachePattern)

	raw, err := json.Marshal(summary)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"productsAllExcludedAsCache":true`)
}

// TestFinalize_CacheExclusionWithSurvivorsIsNoGap: exclusions that left a
// product are the normal shape of a build and stay out of coverage.
func TestFinalize_CacheExclusionWithSurvivorsIsNoGap(t *testing.T) {
	summary := finalizeWithCoverage(t, &everyProductExcludingAttestor{
		cacheExcludingAttestor: cacheExcludingAttestor{n: 12, byPattern: map[string]int{"**/__pycache__/**": 12}},
	})
	assert.Equal(t, uint64(12), summary.Diagnostics.ProductsExcludedAsCache)
	assert.False(t, summary.Diagnostics.ProductsAllExcludedAsCache)
	assert.False(t, hasGap(summary.Coverage, GapProductsExcludedByCachePattern))
	assert.True(t, summary.Coverage.Complete, "no gap: the pre-set coverage is left alone")
	raw, err := json.Marshal(summary)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "productsAllExcludedAsCache")
}
