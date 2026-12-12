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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// diffIdentity is valid only where the engine can bind through a commit
// subject and hand the rego both the facts and the bound commit's merge base.
func TestDiffIdentity_Validation(t *testing.T) {
	w := newSignerWorld(t)
	base := func() Policy {
		p := mergeBasePolicy(w, regoBaseIsMergeBase, true)
		ext := p.ExternalAttestations["review"]
		ext.DiffIdentity = true
		ext.CommitSubject = signerPredicateType + "/commithash:"
		p.ExternalAttestations["review"] = ext
		return p
	}
	require.NoError(t, base().Validate())

	for _, tc := range []struct {
		name string
		edit func(*ExternalAttestation)
		want string
	}{
		{"no commit subject", func(e *ExternalAttestation) { e.CommitSubject = "" }, "diffIdentity needs commitSubject"},
		{"no merge base", func(e *ExternalAttestation) { e.MergeBase = false }, "diffIdentity needs mergeBase"},
		{"no rego", func(e *ExternalAttestation) { e.RegoPolicies = nil }, "rego"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := base()
			ext := p.ExternalAttestations["review"]
			tc.edit(&ext)
			p.ExternalAttestations["review"] = ext
			assert.ErrorContains(t, p.Validate(), tc.want)
		})
	}
}

// The facts are the verifier's alone and are dropped whole when they are not
// about the commit under evaluation; a malformed listed commit is dropped, an
// identity that is not pdi/1 is unknown, and the list is bounded.
func TestDiffIdentity_FactsAreCleaned(t *testing.T) {
	head := strings.Repeat("1", 40)
	good := "pdi/1:" + strings.Repeat("a", 64)
	exts := map[string]ExternalAttestation{"review": {DiffIdentity: true}}
	ask := func(f DiffIdentityFacts, err error, digests []string, binding string) *DiffIdentityFacts {
		vo := &verifyOptions{subjectDigests: digests, commitBinding: binding,
			diffIdentity: func(context.Context) (DiffIdentityFacts, error) { return f, err }}
		return diffIdentityFor(context.Background(), vo, exts)
	}
	facts := DiffIdentityFacts{Algo: "pdi/1", Head: DiffIdentityFact{Commit: head, Identity: good, MergeBase: strings.Repeat("2", 40)}}

	assert.Nil(t, ask(facts, errors.New("no answer"), []string{"sha1:" + head}, ""), "an error is no facts")
	assert.Nil(t, ask(facts, nil, []string{"sha1:" + strings.Repeat("9", 40)}, ""), "facts about another commit are dropped")
	assert.Nil(t, ask(facts, nil, []string{"sha1:" + head}, strings.Repeat("9", 40)), "facts about a commit other than the binding are dropped")
	assert.Nil(t, diffIdentityFor(context.Background(), &verifyOptions{subjectDigests: []string{"sha1:" + head},
		diffIdentity: func(context.Context) (DiffIdentityFacts, error) { return facts, nil }}, map[string]ExternalAttestation{"x": {}}),
		"no external declares it: never asked")

	f := facts
	f.Head.Identity = "sha256:" + strings.Repeat("a", 64)
	f.Reviewed = []DiffIdentityFact{
		{Commit: strings.Repeat("c", 40), Identity: good, MergeBase: strings.Repeat("3", 40)},
		{Commit: strings.Repeat("c", 40), Identity: good, MergeBase: strings.Repeat("3", 40)}, // repeat
		{Commit: "not-a-commit", Identity: good, MergeBase: strings.Repeat("3", 40)},
		{Commit: strings.Repeat("d", 40), Identity: good},                  // no merge base
		{Commit: head, Identity: good, MergeBase: strings.Repeat("3", 40)}, // the head itself
	}
	for i := 0; i < MaxDiffIdentityReviewed-1; i++ {
		f.Reviewed = append(f.Reviewed, DiffIdentityFact{Commit: strings.Repeat("e", 38) + string(rune('a'+i%6)) + string(rune('a'+i/6)), Identity: good, MergeBase: strings.Repeat("3", 40)})
	}
	got := ask(f, nil, []string{"sha1:" + head}, "")
	require.NotNil(t, got)
	assert.Equal(t, "", got.Head.Identity, "an identity that is not pdi/1 is unknown")
	assert.Len(t, got.Reviewed, MaxDiffIdentityReviewed, "exactly the bound is kept whole")

	over := f
	over.Reviewed = append(append([]DiffIdentityFact{}, f.Reviewed...), DiffIdentityFact{Commit: strings.Repeat("f", 40), Identity: good, MergeBase: strings.Repeat("3", 40)})
	gotOver := ask(over, nil, []string{"sha1:" + head}, "")
	require.NotNil(t, gotOver)
	assert.Empty(t, gotOver.Reviewed, "one over the bound binds no listed commit, never a truncated list")
	assert.Equal(t, strings.Repeat("c", 40), got.Reviewed[0].Commit)
	for _, r := range got.Reviewed[1:] {
		assert.NotEqual(t, strings.Repeat("c", 40), r.Commit)
		assert.NotEqual(t, head, r.Commit)
	}
}

// input.diffIdentity carries the pushed repository as the verifier names it
// and each commit's verified pushers, so a release can refuse a review signed
// for another repository's copy of the commit, or by whoever pushed it.
func TestDiffIdentity_InputNamesRepositoryAndPushers(t *testing.T) {
	d := &DiffIdentityFacts{Algo: "pdi/1", Repository: "github.com/testifysec/judge",
		Head: DiffIdentityFact{Commit: strings.Repeat("1", 40), Identity: "pdi/1:" + strings.Repeat("a", 64), MergeBase: strings.Repeat("2", 40)}}
	bound := DiffIdentityFact{Commit: strings.Repeat("c", 40), Identity: "pdi/1:" + strings.Repeat("a", 64), MergeBase: strings.Repeat("3", 40), Pushers: []string{"spiffe://x/agent/1"}}
	in := d.input(&bound)
	assert.Equal(t, "github.com/testifysec/judge", in["repository"])
	assert.Equal(t, []interface{}{"spiffe://x/agent/1"}, in["bound"].(map[string]interface{})["pushers"])
	assert.Equal(t, []interface{}{}, in["head"].(map[string]interface{})["pushers"], "no pushers is an empty list, never null")
	assert.Nil(t, (&DiffIdentityFacts{Algo: "pdi/1", Head: d.Head}).input(nil)["repository"], "an unnamed repository is null")
}

// input.diffIdentity carries the generated paths each identity left out, so a
// release can refuse to carry a review when one of them changed after it.
func TestDiffIdentity_InputNamesExcludedGeneratedPaths(t *testing.T) {
	d := &DiffIdentityFacts{Algo: "pdi/1",
		Head: DiffIdentityFact{Commit: strings.Repeat("1", 40), ExcludedKnown: true, Excluded: []DiffIdentityPath{{Path: "gen/x.go", Mode: "100644", Blob: strings.Repeat("e", 40)}}}}
	in := d.input(nil)
	assert.Equal(t, []interface{}{map[string]interface{}{"path": "gen/x.go", "mode": "100644", "blob": strings.Repeat("e", 40)}}, in["head"].(map[string]interface{})["excluded"])
	b := DiffIdentityFact{Commit: strings.Repeat("c", 40), ExcludedKnown: true}
	assert.Equal(t, []interface{}{}, d.input(&b)["bound"].(map[string]interface{})["excluded"], "a stated empty list is an empty list")
	u := DiffIdentityFact{Commit: strings.Repeat("c", 40)}
	assert.Nil(t, d.input(&u)["bound"].(map[string]interface{})["excluded"], "a list never stated is null, never empty")
}
