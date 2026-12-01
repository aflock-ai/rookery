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
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An external that declares mergeBase reads the verifier's merge base of the
// commit under evaluation and main as input.mergeBase.commit
// (docs/design/planned/review-base-binding.md). The requester chooses a
// review's base; only the verifier's answer can say whether it is the change's
// merge base.

const (
	mbHonest = "1111111111111111111111111111111111111111"
	mbOther  = "2222222222222222222222222222222222222222"
)

// regoBaseIsMergeBase admits a predicate whose base is the verifier's merge base.
var regoBaseIsMergeBase = []byte(`
package test

deny[msg] {
	not input.attestation.base == input.mergeBase.commit
	msg := sprintf("base %v is not the merge base %v", [object.get(input.attestation, "base", "missing"), object.get(object.get(input, "mergeBase", {}), "commit", "missing")])
}
`)

func mergeBasePolicy(w signerWorld, rego []byte, mergeBase bool) Policy {
	return Policy{
		Expires: futureExpiry(),
		Roots:   map[string]Root{"root1": {Certificate: w.pem}},
		Steps:   map[string]Step{},
		ExternalAttestations: map[string]ExternalAttestation{
			"review": {
				Name:          "review",
				PredicateType: signerPredicateType,
				Required:      true,
				SignerInput:   true,
				MergeBase:     mergeBase,
				Functionaries: []Functionary{anyFunctionary("root1")},
				RegoPolicies:  []RegoPolicy{{Module: rego, Name: "base.rego"}},
			},
		},
	}
}

func runMergeBase(t *testing.T, p Policy, base string, opts ...VerifyOption) (bool, ExternalResult, error) {
	t.Helper()
	return runMergeBasePredicate(t, p, `{"base":"`+base+`"}`, opts...)
}

func runMergeBasePredicate(t *testing.T, p Policy, predicate string, opts ...VerifyOption) (bool, ExternalResult, error) {
	t.Helper()
	w := newSignerWorld(t)
	p.Roots = map[string]Root{"root1": {Certificate: w.pem}}
	agent := w.leaf(t, nil, agentSPIFFE, "")
	env := mkExternalEnvelope(t, signerPredicateType, []byte(predicate), agent)
	ms := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{signerPredicateType: {env}}}
	all := append([]VerifyOption{WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact"})}, opts...)
	pass, _, ext, err := p.VerifyWithExternals(context.Background(), all...)
	return pass, ext["review"], err
}

func answer(sha string, err error) MergeBase {
	return func(context.Context) (string, error) { return sha, err }
}

func TestMergeBase_HonestBasePasses(t *testing.T) {
	p := mergeBasePolicy(newSignerWorld(t), regoBaseIsMergeBase, true)
	pass, er, err := runMergeBase(t, p, mbHonest, WithMergeBase(answer(mbHonest, nil)))
	require.NoError(t, err)
	assert.True(t, pass)
	assert.Len(t, er.Passed, 1)
}

// The attack of #24740: a review of base..head where base is not the change's
// merge base (head~1, or an older main) reviewed less than the change.
func TestMergeBase_OtherBaseIsRefused(t *testing.T) {
	p := mergeBasePolicy(newSignerWorld(t), regoBaseIsMergeBase, true)
	pass, er, err := runMergeBase(t, p, mbOther, WithMergeBase(answer(mbHonest, nil)))
	require.Error(t, err)
	assert.False(t, pass)
	require.Len(t, er.Rejected, 1)
	assert.Contains(t, er.Rejected[0].Reason.Error(), "is not the merge base "+mbHonest)
}

// A review that names no base is refused: the denial's message must not read
// the missing field, or the rule would be undefined and deny nothing.
func TestMergeBase_MissingBaseIsRefused(t *testing.T) {
	p := mergeBasePolicy(newSignerWorld(t), regoBaseIsMergeBase, true)
	pass, er, err := runMergeBasePredicate(t, p, `{}`, WithMergeBase(answer(mbHonest, nil)))
	require.Error(t, err)
	assert.False(t, pass)
	require.Len(t, er.Rejected, 1)
	assert.Contains(t, er.Rejected[0].Reason.Error(), "base missing is not the merge base "+mbHonest)
}

// No answer is never a pass: a verify without the option, an answer that is an
// error, and an answer that is not an object id all refuse the release as
// unavailable before any candidate is judged.
func TestMergeBase_NoAnswerRefusesAsUnavailable(t *testing.T) {
	p := mergeBasePolicy(newSignerWorld(t), regoBaseIsMergeBase, true)
	cases := map[string][]VerifyOption{
		"no option":       nil,
		"error":           {WithMergeBase(answer("", errors.New("pushgate sent none")))},
		"empty":           {WithMergeBase(answer("", nil))},
		"not an id":       {WithMergeBase(answer("main", nil))},
		"upper case":      {WithMergeBase(answer(strings.ToUpper("abcdef")+mbHonest[6:], nil))},
		"short":           {WithMergeBase(answer(mbHonest[:39], nil))},
		"sha256 too long": {WithMergeBase(answer(strings.Repeat("a", 65), nil))},
	}
	for name, opts := range cases {
		pass, er, err := runMergeBase(t, p, mbHonest, opts...)
		require.Error(t, err, name)
		assert.ErrorIs(t, err, ErrEvidenceUnavailable, name)
		assert.False(t, pass, name)
		assert.Empty(t, er.Passed, name)
	}
}

// A sha256 repository's merge base is a 64-hex id.
func TestMergeBase_Sha256IdIsAnAnswer(t *testing.T) {
	id := strings.Repeat("ab", 32)
	p := mergeBasePolicy(newSignerWorld(t), regoBaseIsMergeBase, true)
	pass, _, err := runMergeBase(t, p, id, WithMergeBase(answer(id, nil)))
	require.NoError(t, err)
	assert.True(t, pass)
}

// An external that does not declare it never sees the answer, and never asks.
func TestMergeBase_UndeclaredNeverReadsIt(t *testing.T) {
	leak := []byte(`
package test
deny[msg] {
	input.mergeBase
	msg := "mergeBase leaked into an external that did not declare it"
}
`)
	asked := false
	p := mergeBasePolicy(newSignerWorld(t), leak, false)
	pass, _, err := runMergeBase(t, p, mbOther, WithMergeBase(func(context.Context) (string, error) {
		asked = true
		return mbHonest, nil
	}))
	require.NoError(t, err)
	assert.True(t, pass)
	assert.False(t, asked)
}

// A signed predicate that carries its own mergeBase cannot stand in for the
// verifier's answer: the predicate claims the requester's base is the merge
// base, the verifier says otherwise, and the verifier decides.
func TestMergeBase_PredicateCannotSupplyIt(t *testing.T) {
	forged := `{"base":"` + mbOther + `","mergeBase":{"commit":"` + mbOther + `"}}`
	p := mergeBasePolicy(newSignerWorld(t), regoBaseIsMergeBase, true)
	pass, er, err := runMergeBasePredicate(t, p, forged, WithMergeBase(answer(mbHonest, nil)))
	require.Error(t, err)
	assert.False(t, pass)
	require.Len(t, er.Rejected, 1)
	assert.Contains(t, er.Rejected[0].Reason.Error(), "is not the merge base "+mbHonest)
}

func TestMergeBase_Validation(t *testing.T) {
	w := newSignerWorld(t)
	noSigner := mergeBasePolicy(w, regoBaseIsMergeBase, true)
	ext := noSigner.ExternalAttestations["review"]
	ext.SignerInput = false
	noSigner.ExternalAttestations["review"] = ext
	assert.ErrorContains(t, noSigner.Validate(), "mergeBase needs signerInput")

	noRego := mergeBasePolicy(w, regoBaseIsMergeBase, true)
	ext = noRego.ExternalAttestations["review"]
	ext.RegoPolicies = nil
	noRego.ExternalAttestations["review"] = ext
	assert.ErrorContains(t, noRego.Validate(), "mergeBase is read only by the external's rego")

	withSubjectFrom := mergeBasePolicy(w, regoBaseIsMergeBase, true)
	ext = withSubjectFrom.ExternalAttestations["review"]
	ext.SubjectFrom = &SubjectFrom{Step: "build"}
	withSubjectFrom.ExternalAttestations["review"] = ext
	assert.ErrorContains(t, withSubjectFrom.Validate(), "mergeBase does not combine with subjectFrom")

	require.NoError(t, mergeBasePolicy(w, regoBaseIsMergeBase, true).Validate())
}
