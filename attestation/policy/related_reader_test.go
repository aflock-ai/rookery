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

package policy

import (
	"context"
	"errors"
	"testing"

	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RelatedStatements reads exactly the selection the engine hands an
// external's rego as input.related.

func relatedHeads(rs []RelatedStatement) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		h, _ := r.Predicate["head"].(string)
		out = append(out, h)
	}
	return out
}

func TestRelatedStatements_IsTheEnginesSelection(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	stranger := newSignerWorld(t).leaf(t, nil, agentSPIFFE, "")
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	b := relatedStatement(t, "b", testChangeKey, relatedPrefix, review("b", "2026-11-26T02:00:00Z"), signer)
	c := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	otherPrefix := relatedStatement(t, "x", testChangeKey, "https://example.com/other/v1/changeid:", review("x", "2026-11-26T01:30:00Z"), signer)
	unsigned := relatedStatement(t, "y", testChangeKey, relatedPrefix, review("y", "2026-11-26T01:40:00Z"), stranger)
	otherType := relatedStatementOf(t, "https://example.com/other-type/v1", "z", testChangeKey, relatedPrefix, review("z", "2026-11-26T01:50:00Z"), signer)
	pool := []source.StatementEnvelope{c, otherPrefix, unsigned, otherType, a, b, a}
	src := &relatedSource{byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): pool}}
	p := relatedPolicy(w, regoRelatedHeads, codeReviewRelated, true)

	got, err := p.RelatedStatements(context.Background(), src, "review", testChangeKey)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b", "c"}, relatedHeads(got), "every accepted statement, once, oldest first, the candidate included")
	assert.Equal(t, 1, src.searches[relatedDigest(testChangeKey)])

	// Pinned to the engine: the input.related relatedCache.into builds for
	// candidate c is this reader's answer less c, on the same inputs.
	ext := p.ExternalAttestations["review"]
	bundles, err := p.TrustBundles()
	require.NoError(t, err)
	regoCtx := map[string]interface{}{}
	engineSrc := &relatedSource{byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): pool}}
	require.NoError(t, newRelatedCache().into(context.Background(), &verifyOptions{verifiedSource: engineSrc}, "review", ext, c, nil, bundles, regoCtx))
	engine, _ := regoCtx[relatedContextKey].([]interface{})
	engineDigests := make([]string, 0, len(engine))
	for _, e := range engine {
		fact, _ := e.(map[string]interface{})
		d, _ := fact[statementDigestKey].(string)
		engineDigests = append(engineDigests, d)
	}
	var readerDigests []string
	for _, r := range got {
		if r.StatementDigest != payloadDigest(c.Envelope.Payload) {
			readerDigests = append(readerDigests, r.StatementDigest)
		}
	}
	require.Len(t, engineDigests, 2)
	assert.Equal(t, engineDigests, readerDigests)
}

func TestRelatedStatements_Refusals(t *testing.T) {
	w := newSignerWorld(t)
	p := relatedPolicy(w, regoRelatedHeads, codeReviewRelated, true)
	_, err := p.RelatedStatements(context.Background(), &relatedSource{}, "nope", testChangeKey)
	assert.True(t, errors.Is(err, ErrNoRelated), "%v", err)
	noRel := relatedPolicy(w, regoRelatedHeads, nil, true)
	_, err = noRel.RelatedStatements(context.Background(), &relatedSource{}, "review", testChangeKey)
	assert.True(t, errors.Is(err, ErrNoRelated), "%v", err)
	_, err = p.RelatedStatements(context.Background(), &relatedSource{err: errors.New("down")}, "review", testChangeKey)
	assert.True(t, errors.Is(err, ErrEvidenceUnavailable), "a failed search is unavailable, never empty: %v", err)
	_, err = p.RelatedStatements(context.Background(), &relatedSource{}, "review", "")
	assert.Error(t, err)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	undated := relatedStatement(t, "a", testChangeKey, relatedPrefix, map[string]any{"head": "a"}, signer)
	_, err = p.RelatedStatements(context.Background(), &relatedSource{byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): {undated}}}, "review", testChangeKey)
	assert.Error(t, err, "a statement it cannot order is an error")
}

// A statement of the verify's own search (already) counts only when it
// carries the change digest, which the change-digest search also returns: the
// engine given already and the reader without it count the same statements.
func TestRelatedStatements_AlreadyAddsNothingTheSearchMisses(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	b := relatedStatement(t, "b", testChangeKey, relatedPrefix, review("b", "2026-11-26T02:00:00Z"), signer)
	c := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	noKey := relatedStatement(t, "n", "", relatedPrefix, review("n", "2026-11-26T01:30:00Z"), signer)
	p := relatedPolicy(w, regoRelatedHeads, codeReviewRelated, true)
	byDigest := map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): {a, b, c}}
	bundles, err := p.TrustBundles()
	require.NoError(t, err)
	regoCtx := map[string]interface{}{}
	already := []source.StatementEnvelope{a, noKey, c}
	require.NoError(t, newRelatedCache().into(context.Background(), &verifyOptions{verifiedSource: &relatedSource{byDigest: byDigest}}, "review", p.ExternalAttestations["review"], c, already, bundles, regoCtx))
	engine, _ := regoCtx[relatedContextKey].([]interface{})
	got, err := p.RelatedStatements(context.Background(), &relatedSource{byDigest: byDigest}, "review", testChangeKey)
	require.NoError(t, err)
	assert.Len(t, engine, 2, "a and b; c is the candidate, and the keyless statement never counts")
	assert.Equal(t, []string{"a", "b", "c"}, relatedHeads(got))
}

func TestVerifiedSourceFor(t *testing.T) {
	w := newSignerWorld(t)
	p := relatedPolicy(w, regoRelatedHeads, codeReviewRelated, true)
	vs, err := p.VerifiedSourceFor(source.NewMemorySource())
	require.NoError(t, err)
	require.NotNil(t, vs)
}
