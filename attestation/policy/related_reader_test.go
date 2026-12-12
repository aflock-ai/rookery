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
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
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

// reviewSigner is a signer whose leaf ca issued with the SPIFFE URI given,
// the shape the platform Fulcio gives an enrolled agent.
func reviewSigner(t *testing.T, ca diffCA, spiffe string) cryptoutil.Signer {
	t.Helper()
	u, err := url.Parse(spiffe)
	require.NoError(t, err)
	leaf := diffMintCert(t, &x509.Certificate{
		Subject:   pkix.Name{CommonName: "reviewer"},
		URIs:      []*url.URL{u},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, &ca)
	sg, err := cryptoutil.NewSigner(leaf.key, cryptoutil.SignWithCertificate(leaf.cert))
	require.NoError(t, err)
	return sg
}

// signedReview is a real DSSE envelope over the review of head, signed by
// sg with an RFC 3161 token from tsa.
func signedReview(t *testing.T, head string, sg cryptoutil.Signer, tsa diffTSA) dsse.Envelope {
	t.Helper()
	payload := relatedStatement(t, head, testChangeKey, relatedPrefix, review(head, "2026-11-26T0"+head+":00:00Z")).Envelope.Payload
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload),
		dsse.SignWithSigners(sg), dsse.SignWithTimestampers(diffStamper{tsa: tsa, at: time.Now()}))
	require.NoError(t, err)
	return env
}

// VerifiedSourceFor plus RelatedStatements over real signed evidence: only a
// review whose signature verifies, under the policy's root and TSA, by a
// signer the external's functionary accepts, is read.
func TestVerifiedSourceFor(t *testing.T) {
	root := diffMintCert(t, diffCATemplate("review root"), nil)
	stranger := diffMintCert(t, diffCATemplate("stranger root"), nil)
	tsaRoot := diffMintCert(t, diffCATemplate("review tsa root"), nil)
	tsaLeaf := diffMintCert(t, &x509.Certificate{
		Subject:   pkix.Name{CommonName: "review tsa"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}, &tsaRoot)
	tsa := diffTSA{root: tsaRoot.cert, leaf: tsaLeaf.cert, key: tsaLeaf.key}

	functionary := Functionary{Type: "root", CertConstraint: CertConstraint{
		CommonName: "*", DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"},
		URIs: []string{agentSPIFFE}, Roots: []string{"root1"},
	}}
	p := Policy{
		Expires:              futureExpiry(),
		Roots:                map[string]Root{"root1": {Certificate: diffPEM(root.cert)}},
		TimestampAuthorities: map[string]Root{"tsa1": {Certificate: diffPEM(tsa.root)}},
		Steps:                map[string]Step{},
		ExternalAttestations: map[string]ExternalAttestation{
			"review": {
				Name: "review", PredicateType: relatedType, Required: true,
				Functionaries: []Functionary{functionary},
				RegoPolicies:  []RegoPolicy{{Module: regoRelatedHeads, Name: "related.rego"}},
				Related:       codeReviewRelated,
			},
		},
	}

	good := signedReview(t, "1", reviewSigner(t, root, agentSPIFFE), tsa)
	notFunctionary := signedReview(t, "2", reviewSigner(t, root, "spiffe://platform.example/tenant/t/agent/other"), tsa)
	// The signature, with its own valid token, is over another payload: the
	// certificate and the timestamp verify, the signature over this one does not.
	badSig := signedReview(t, "3", reviewSigner(t, root, agentSPIFFE), tsa)
	badSig.Signatures = signedReview(t, "4", reviewSigner(t, root, agentSPIFFE), tsa).Signatures
	untrustedRoot := signedReview(t, "5", reviewSigner(t, stranger, agentSPIFFE), tsa)

	mem := source.NewMemorySource()
	for ref, env := range map[string]dsse.Envelope{"good": good, "not-functionary": notFunctionary, "bad-signature": badSig, "untrusted-root": untrustedRoot} {
		require.NoError(t, mem.LoadEnvelope(ref, env))
	}
	vs, err := p.VerifiedSourceFor(mem)
	require.NoError(t, err)
	got, err := p.RelatedStatements(context.Background(), vs, "review", testChangeKey)
	require.NoError(t, err)
	assert.Equal(t, []string{"1"}, relatedHeads(got),
		"only the functionary's review is read; a non-functionary, a bad signature and an untrusted root are not")
}
