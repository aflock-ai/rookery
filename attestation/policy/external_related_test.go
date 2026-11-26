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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An external with related hands its rego the other signed statements of its
// own predicate type that share a key read from the candidate's predicate
// (judge docs/design/planned/review-severity-stability.md, decision 7): the
// next code review of a change is held to the change's earlier reviews.

const (
	relatedType   = "https://example.com/related-review/v1"
	relatedPrefix = "https://example.com/related-review/v1/changeid:"
	testChangeKey = "acme/app/0b7e1c2a-4d3f-4a6b-9c8d-1e2f3a4b5c6d"
)

func relatedDigest(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// relatedStatement is a signed statement of relatedType about one head, with
// the change subject for key (none when key is ""), and the predicate given.
func relatedStatement(t *testing.T, head, key, prefix string, predicate map[string]any, verifiers ...cryptoutil.Verifier) source.StatementEnvelope {
	t.Helper()
	return relatedStatementOf(t, relatedType, head, key, prefix, predicate, verifiers...)
}

func relatedStatementOf(t *testing.T, typ, head, key, prefix string, predicate map[string]any, verifiers ...cryptoutil.Verifier) source.StatementEnvelope {
	t.Helper()
	subjects := []intoto.Subject{{Name: "pkg:example/artifact:" + head, Digest: map[string]string{"sha256": "artifact"}}}
	if key != "" {
		subjects = append(subjects, intoto.Subject{Name: prefix + key, Digest: map[string]string{"sha256": relatedDigest(key)}})
	}
	raw, err := json.Marshal(predicate)
	require.NoError(t, err)
	stmt := intoto.Statement{Type: intoto.StatementType, PredicateType: typ, Subject: subjects, Predicate: raw}
	payload, err := json.Marshal(stmt)
	require.NoError(t, err)
	return source.StatementEnvelope{
		Envelope:  dsse.Envelope{Payload: payload, PayloadType: intoto.PayloadType},
		Statement: stmt,
		Attestor:  attestation.NewRawAttestation(typ, raw),
		Verifiers: verifiers,
		Reference: "ref-" + head,
	}
}

func review(head, at string) map[string]any {
	return map[string]any{"head": head, "repository": "acme/app", "changeId": "0b7e1c2a-4d3f-4a6b-9c8d-1e2f3a4b5c6d", "timeVerified": at}
}

// relatedSource answers the verify's own search with self, and a search by
// a change digest with what byDigest holds for it, counting those searches.
type relatedSource struct {
	self     []source.StatementEnvelope
	byDigest map[string][]source.StatementEnvelope
	err      error
	searches map[string]int
}

func (s *relatedSource) Search(context.Context, string, []string, []string) ([]source.CollectionVerificationResult, error) {
	return nil, nil
}

func (s *relatedSource) SearchByPredicateType(_ context.Context, _ []string, digests []string) ([]source.StatementEnvelope, error) {
	if len(digests) == 1 && digests[0] != "sha256:artifact" {
		d, ok := strings.CutPrefix(digests[0], "sha256:")
		if !ok {
			return nil, fmt.Errorf("related search digest %q is not an algorithm:value key", digests[0])
		}
		if s.searches == nil {
			s.searches = map[string]int{}
		}
		s.searches[d]++
		if s.err != nil {
			return nil, s.err
		}
		return s.byDigest[d], nil
	}
	return s.self, nil
}

func relatedPolicy(w signerWorld, rego []byte, rel *Related, signerInput bool) Policy {
	return Policy{
		Expires: futureExpiry(),
		Roots:   map[string]Root{"root1": {Certificate: w.pem}},
		Steps:   map[string]Step{},
		ExternalAttestations: map[string]ExternalAttestation{
			"review": {
				Name: "review", PredicateType: relatedType, Required: true, SignerInput: signerInput,
				Functionaries: []Functionary{anyFunctionary("root1")},
				RegoPolicies:  []RegoPolicy{{Module: rego, Name: "related.rego"}},
				Related:       rel,
			},
		},
	}
}

var codeReviewRelated = &Related{Paths: []string{"repository", "changeId"}, SubjectPrefix: relatedPrefix}

// regoRelatedHeads passes only when input.related lists exactly the heads
// "a", "b" in that order and input.self names this statement.
var regoRelatedHeads = []byte(`
package test

heads := [r.predicate.head | r := input.related[_]]

deny[msg] {
	heads != ["a", "b"]
	msg := sprintf("related heads %v", [heads])
}

deny[msg] {
	not regex.match("^[0-9a-f]{64}$", input.self.statementDigest)
	msg := "no self digest"
}

deny[msg] {
	r := input.related[_]
	not regex.match("^[0-9a-f]{64}$", r.statementDigest)
	msg := "a related statement has no digest"
}

deny[msg] {
	r := input.related[_]
	not r.timeVerified == r.predicate.timeVerified
	msg := "a related statement's time is not its signed timeVerified"
}
`)

func verifyRelated(t *testing.T, p Policy, src *relatedSource) (bool, ExternalResult, error) {
	t.Helper()
	pass, _, ext, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:artifact"}))
	return pass, ext["review"], err
}

func TestRelated_ListsTheChangesOtherSignedStatementsOldestFirst(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	b := relatedStatement(t, "b", testChangeKey, relatedPrefix, review("b", "2026-11-26T02:00:00Z"), signer)
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{
		relatedDigest(testChangeKey): {b, self, a},
	}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, regoRelatedHeads, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// Only a statement whose signed subject is exactly prefix+key, and whose
// signer a functionary accepts, is related: a digest match alone is not.
func TestRelated_DropsWrongSubjectsAndUnacceptedSigners(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	stranger := newSignerWorld(t).leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	b := relatedStatement(t, "b", testChangeKey, relatedPrefix, review("b", "2026-11-26T02:00:00Z"), signer)
	otherPrefix := relatedStatement(t, "x", testChangeKey, "https://example.com/other/v1/changeid:", review("x", "2026-11-26T01:30:00Z"), signer)
	unsigned := relatedStatement(t, "y", testChangeKey, relatedPrefix, review("y", "2026-11-26T01:40:00Z"), stranger)
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{
		relatedDigest(testChangeKey): {a, otherPrefix, unsigned, b},
	}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, regoRelatedHeads, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// A tie in signed time is ordered by the statement digest, so every reader of
// the same history walks it in the same order.
func TestRelated_TiesOrderByStatementDigest(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	b := relatedStatement(t, "b", testChangeKey, relatedPrefix, review("b", "2026-11-26T01:00:00Z"), signer)
	da, db := sha256.Sum256(a.Envelope.Payload), sha256.Sum256(b.Envelope.Payload)
	want := `["a", "b"]`
	if hex.EncodeToString(db[:]) < hex.EncodeToString(da[:]) {
		want = `["b", "a"]`
	}
	rego := []byte(fmt.Sprintf(`
package test
heads := [r.predicate.head | r := input.related[_]]
deny[msg] {
	heads != %s
	msg := sprintf("related heads %%v", [heads])
}
`, want))
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{
		relatedDigest(testChangeKey): {b, a},
	}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// A candidate that names no change has no related statements: the list is
// empty, never absent, and nothing is searched.
func TestRelated_NoKeyIsAnEmptyList(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", "", relatedPrefix, map[string]any{"head": "c", "timeVerified": "2026-11-26T03:00:00Z"}, signer)
	rego := []byte(`
package test
deny[msg] {
	not is_array(input.related)
	msg := "related is not a list"
}
deny[msg] {
	count(input.related) != 0
	msg := "related is not empty"
}
`)
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
	assert.Empty(t, src.searches)
}

// A search that fails is not an empty history: the candidate is refused.
func TestRelated_SearchFailureRefuses(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	src := &relatedSource{self: []source.StatementEnvelope{self}, err: errors.New("archivista down")}
	pass, er, err := verifyRelated(t, relatedPolicy(w, regoAccept, codeReviewRelated, true), src)
	require.Error(t, err)
	assert.False(t, pass)
	require.Len(t, er.Rejected, 1)
	assert.ErrorIs(t, er.Rejected[0].Reason, ErrEvidenceUnavailable)
	assert.Contains(t, er.Rejected[0].Reason.Error(), "archivista down")
}

// A related statement without a signed RFC 3339 timeVerified cannot be placed
// in the history, so the candidate is refused rather than judged on a guess.
func TestRelated_UnorderableStatementRefuses(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	bad := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "yesterday"), signer)
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): {bad}}}
	_, er, err := verifyRelated(t, relatedPolicy(w, regoAccept, codeReviewRelated, true), src)
	require.Error(t, err)
	require.Len(t, er.Rejected, 1)
	assert.Contains(t, er.Rejected[0].Reason.Error(), "timeVerified")
}

// Every candidate of one key reads one search: a source may return each
// statement once per verify, so a second search would see an emptied history.
func TestRelated_OneSearchPerKey(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	c1 := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	c2 := relatedStatement(t, "c2", testChangeKey, relatedPrefix, review("c2", "2026-11-26T04:00:00Z"), signer)
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	rego := []byte(`
package test
deny[msg] {
	count([r | r := input.related[_]; r.predicate.head == "a"]) != 1
	msg := "the earlier review is missing"
}
`)
	src := &relatedSource{self: []source.StatementEnvelope{c1, c2}, byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): {a, c1, c2}}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
	assert.Len(t, er.Passed, 2)
	assert.Equal(t, 1, src.searches[relatedDigest(testChangeKey)])
}

func TestRelated_PolicyValidation(t *testing.T) {
	w := newSignerWorld(t)
	cases := []struct {
		name        string
		rel         *Related
		signerInput bool
		want        string
	}{
		{"needs signerInput", codeReviewRelated, false, "needs signerInput"},
		{"no paths", &Related{SubjectPrefix: relatedPrefix}, true, "names no path"},
		{"empty path", &Related{Paths: []string{""}, SubjectPrefix: relatedPrefix}, true, "path"},
		{"relative prefix", &Related{Paths: []string{"changeId"}, SubjectPrefix: "changeid:"}, true, "subjectPrefix"},
		{"prefix without colon", &Related{Paths: []string{"changeId"}, SubjectPrefix: "https://example.com/x"}, true, "subjectPrefix"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := relatedPolicy(w, regoAccept, c.rel, c.signerInput)
			_, _, _, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(&relatedSource{}), WithSubjectDigests([]string{"sha256:artifact"}))
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
		})
	}
}

// The option is part of the policy schema, so a published policy that names
// it validates.
func TestRelated_InTheSchema(t *testing.T) {
	r := new(jsonschema.Reflector)
	s := r.Reflect(&ExternalAttestation{})
	raw, err := json.Marshal(s)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"related"`)
}

// A source may return each statement once per verify, so an earlier review
// of the same head that the verify's own search already returned is not in
// the related search. It is still related.
func TestRelated_IncludesStatementsTheVerifysOwnSearchReturned(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	rerun := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	first := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T02:00:00Z"), signer)
	rego := []byte(`
package test
deny[msg] {
	input.self.timeVerified == "2026-11-26T03:00:00Z"
	count(input.related) != 1
	msg := sprintf("the rerun sees %d earlier reviews, want 1", [count(input.related)])
}
`)
	// The seen-set source: the related search returns nothing already returned.
	src := &relatedSource{self: []source.StatementEnvelope{rerun, first}, byDigest: map[string][]source.StatementEnvelope{}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
	assert.Len(t, er.Passed, 2, "the rerun itself passed, not only the first review")
}

// Two reviews signed within one second keep their order and their times.
func TestRelated_KeepsFractionalSeconds(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00.9Z"), signer)
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T03:00:00.1Z"), signer)
	rego := []byte(`
package test
deny[msg] {
	not input.self.timeVerified == "2026-11-26T03:00:00.9Z"
	msg := "self time is not 03:00:00.9Z"
}
deny[msg] {
	not input.related[0].timeVerified == "2026-11-26T03:00:00.1Z"
	msg := "related time is not 03:00:00.1Z"
}
`)
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): {a}}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// Two externals of different types over one change each read their own
// type's statements: one search result never stands in for another type.
func TestRelated_CacheIsPerPredicateType(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	const otherType = "https://example.com/related-review/v2"
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	self2 := relatedStatementOf(t, otherType, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	src := &typedRelatedSource{self: map[string]source.StatementEnvelope{relatedType: self, otherType: self2}, related: map[string][]source.StatementEnvelope{relatedType: {a}, otherType: nil}}
	p := relatedPolicy(w, []byte(`
package test
deny[msg] {
	count(input.related) != 1
	msg := "the v1 external lost its own history"
}
`), codeReviewRelated, true)
	other := p.ExternalAttestations["review"]
	// Named to sort first, so its search runs before the v1 external's.
	other.Name, other.PredicateType = "a-review", otherType
	other.RegoPolicies = []RegoPolicy{{Module: regoAccept, Name: "accept.rego"}}
	p.ExternalAttestations["a-review"] = other
	_, _, ext, _ := p.VerifyWithExternals(context.Background(), WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:artifact"}))
	assert.Len(t, ext["review"].Passed, 1, "%+v", ext["review"].Rejected)
}

// typedRelatedSource answers by predicate type: the verify's own search gets
// self under relatedType, a related search gets related[type].
type typedRelatedSource struct {
	self    map[string]source.StatementEnvelope
	related map[string][]source.StatementEnvelope
}

func (s *typedRelatedSource) Search(context.Context, string, []string, []string) ([]source.CollectionVerificationResult, error) {
	return nil, nil
}

func (s *typedRelatedSource) SearchByPredicateType(_ context.Context, types []string, digests []string) ([]source.StatementEnvelope, error) {
	if len(digests) == 1 && digests[0] == "sha256:artifact" {
		if e, ok := s.self[types[0]]; ok {
			return []source.StatementEnvelope{e}, nil
		}
		return nil, nil
	}
	return s.related[types[0]], nil
}

// A copy of a payload signed by a stranger, met first, does not hide the
// accepted copy of the same payload.
func TestRelated_UnacceptedCopyDoesNotHideTheAcceptedOne(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	stranger := newSignerWorld(t).leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	accepted := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	forged := accepted
	forged.Verifiers = []cryptoutil.Verifier{stranger}
	rego := []byte(`
package test
deny[msg] {
	count(input.related) != 1
	msg := "the accepted copy was hidden"
}
`)
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): {forged, accepted}}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// A statement fetched under one key is absent from a later search of another
// key (the per-verify seen-set). It still counts for the key it carries.
func TestRelated_StatementFetchedUnderAnotherKeyStillCounts(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	const other = "acme/app/11111111-2222-4333-8444-555555555555"
	c1 := relatedStatement(t, "c1", other, relatedPrefix, map[string]any{"head": "c1", "repository": "acme/app", "changeId": "11111111-2222-4333-8444-555555555555", "timeVerified": "2026-11-26T03:00:00Z"}, signer)
	c2 := relatedStatement(t, "c2", testChangeKey, relatedPrefix, review("c2", "2026-11-26T04:00:00Z"), signer)
	// a carries both change subjects; the source returns it only once.
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	a.Statement.Subject = append(a.Statement.Subject, intoto.Subject{Name: relatedPrefix + other, Digest: map[string]string{"sha256": relatedDigest(other)}})
	payload, err := json.Marshal(a.Statement)
	require.NoError(t, err)
	a.Envelope.Payload = payload
	rego := []byte(`
package test
deny[msg] {
	input.self.timeVerified == "2026-11-26T04:00:00Z"
	count(input.related) == 0
	msg := "c2 lost the review fetched under the other key"
}
`)
	src := &relatedSource{self: []source.StatementEnvelope{c1, c2}, byDigest: map[string][]source.StatementEnvelope{
		relatedDigest(other):         {a},
		relatedDigest(testChangeKey): nil,
	}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
	assert.Len(t, er.Passed, 2)
}

// A signed integer reaches the rego exactly.
func TestRelated_IntegersStayExact(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	p := review("a", "2026-11-26T01:00:00Z")
	p["n"] = json.Number("9007199254740993")
	a := relatedStatement(t, "a", testChangeKey, relatedPrefix, p, signer)
	rego := []byte(`
package test
deny[msg] {
	not input.related[0].predicate.n == 9007199254740993
	msg := "n is not exactly 9007199254740993"
}
`)
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): {a}}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// The subject is read from the signed payload: a decoded copy that claims the
// change subject the payload lacks is not related.
func TestRelated_SubjectIsReadFromTheSignedPayload(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	a := relatedStatement(t, "a", "", relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	a.Statement.Subject = append(a.Statement.Subject, intoto.Subject{Name: relatedPrefix + testChangeKey, Digest: map[string]string{"sha256": relatedDigest(testChangeKey)}})
	rego := []byte(`
package test
deny[msg] {
	count(input.related) != 0
	msg := "a subject only the decoded copy claims was counted"
}
`)
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): {a}}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// The signed predicate type is checked, not the source's filter.
func TestRelated_SignedPredicateTypeIsChecked(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	self := relatedStatement(t, "c", testChangeKey, relatedPrefix, review("c", "2026-11-26T03:00:00Z"), signer)
	other := relatedStatementOf(t, "https://example.com/unrelated/v1", "a", testChangeKey, relatedPrefix, review("a", "2026-11-26T01:00:00Z"), signer)
	rego := []byte(`
package test
deny[msg] {
	count(input.related) != 0
	msg := "a statement of another type was counted"
}
`)
	src := &relatedSource{self: []source.StatementEnvelope{self}, byDigest: map[string][]source.StatementEnvelope{relatedDigest(testChangeKey): {other}}}
	pass, er, err := verifyRelated(t, relatedPolicy(w, rego, codeReviewRelated, true), src)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}
