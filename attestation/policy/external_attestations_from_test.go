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
	"testing"

	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An optional step and an external's attestationsFrom (judge
// docs/design/planned/code-review-excluded-generated.md, D40 item 9): a
// review that left generated files out is admitted only beside a signed
// regeneration proof of the same head. The proof is a step no push is
// required to carry, read by the review's external as input.steps.

// regoNeedsProof admits the review only when a passed "proof" collection
// carries the value 7 (standing in for "covers every excluded path").
var regoNeedsProof = []byte(`
package test

proofs := [c | c := input.steps["proof"].collections[_]]

deny[msg] {
	not proven
	msg := sprintf("no passed proof covers the review (%d proofs)", [count(proofs)])
}

proven {
	c := proofs[_]
	c.attestations["` + tsaScanType + `"].tsaTime == 7
}
`)

// regoRefuseAll is a step rego that refuses every collection.
var regoRefuseAll = []byte(`
package test

deny[msg] {
	msg := "refused"
}
`)

func optionalProofPolicy(w signerWorld, rego []byte) Policy {
	return Policy{
		Expires: futureExpiry(),
		Roots:   map[string]Root{"root1": {Certificate: w.pem}},
		Steps: map[string]Step{
			"push-metadata": {
				Name:          "push-metadata",
				Functionaries: []Functionary{anyFunctionary("root1")},
				Attestations:  []Attestation{{Type: tsaScanType}},
			},
			"proof": {
				Name:          "proof",
				Optional:      true,
				Functionaries: []Functionary{anyFunctionary("root1")},
				Attestations:  []Attestation{{Type: tsaScanType}},
			},
		},
		ExternalAttestations: map[string]ExternalAttestation{
			"review": {
				Name:             "review",
				PredicateType:    signerPredicateType,
				Required:         true,
				SignerInput:      true,
				AttestationsFrom: []string{"proof"},
				Functionaries:    []Functionary{anyFunctionary("root1")},
				RegoPolicies:     []RegoPolicy{{Module: rego, Name: "proof.rego"}},
			},
		},
	}
}

func runOptionalProof(t *testing.T, w signerWorld, p Policy, proofs []source.CollectionVerificationResult) (bool, map[string]StepResult, ExternalResult, error) {
	t.Helper()
	push := timedCollection(t, "push-metadata", "gitoid:push-"+t.Name(), tsaScanType, w.leaf(t, nil, pusherSPIFFE, ""), "", 0)
	push.ValidFunctionaries = nil
	env := mkExternalEnvelope(t, signerPredicateType, []byte(`{"verdict":"APPROVED"}`), w.leaf(t, nil, reviewerSPIFFE, ""))
	ms := &stepAwareVerifiedSource{
		byStep:      map[string][]source.CollectionVerificationResult{"push-metadata": {push}, "proof": proofs},
		byPredicate: map[string][]source.StatementEnvelope{signerPredicateType: {env}},
	}
	require.NoError(t, p.Validate())
	pass, steps, ext, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact", "sha256:" + tsaSubject}))
	return pass, steps, ext["review"], err
}

func proofCollection(t *testing.T, w signerWorld, ref string, value int64) source.CollectionVerificationResult {
	t.Helper()
	c := timedCollection(t, "proof", "gitoid:"+ref, tsaScanType, w.leaf(t, nil, reviewerSPIFFE, ""), "", value)
	c.ValidFunctionaries = nil
	return c
}

func TestOptionalStep_AbsentFailsNothingWhenNoRuleNeedsIt(t *testing.T) {
	w := newSignerWorld(t)
	pass, steps, ext, err := runOptionalProof(t, w, optionalProofPolicy(w, regoAccept), nil)
	require.NoError(t, err)
	assert.True(t, pass, "a missing optional step must not fail the policy: %+v", ext.Rejected)
	assert.Empty(t, steps["proof"].Passed)
}

func TestAttestationsFrom_TheExternalReadsTheOptionalStep(t *testing.T) {
	w := newSignerWorld(t)
	pass, _, ext, err := runOptionalProof(t, w, optionalProofPolicy(w, regoNeedsProof),
		[]source.CollectionVerificationResult{proofCollection(t, w, "other", 3), proofCollection(t, w, "good", 7)})
	require.NoError(t, err)
	assert.True(t, pass, "%+v", ext.Rejected)
	assert.Len(t, ext.Passed, 1)
}

func TestAttestationsFrom_NoProofIsAnEmptyListAndRefuses(t *testing.T) {
	w := newSignerWorld(t)
	for name, proofs := range map[string][]source.CollectionVerificationResult{
		"none":          nil,
		"wrong content": {proofCollection(t, w, "bad", 3)},
	} {
		t.Run(name, func(t *testing.T) {
			pass, _, ext, err := runOptionalProof(t, w, optionalProofPolicy(w, regoNeedsProof), proofs)
			assert.False(t, pass)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "no passed proof covers the review")
			assert.Empty(t, ext.Passed)
		})
	}
}

// A proof its own step refused (its rego, a functionary) is not a passed
// collection, so the external never sees it, and the push still is not
// refused for the step itself.
func TestAttestationsFrom_AProofItsStepRefusedIsNotSeen(t *testing.T) {
	w := newSignerWorld(t)
	p := optionalProofPolicy(w, regoNeedsProof)
	proof := p.Steps["proof"]
	proof.Attestations = []Attestation{{Type: tsaScanType, RegoPolicies: []RegoPolicy{{Module: regoRefuseAll, Name: "refuse.rego"}}}}
	p.Steps["proof"] = proof
	pass, _, _, err := runOptionalProof(t, w, p, []source.CollectionVerificationResult{proofCollection(t, w, "good", 7)})
	assert.False(t, pass)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no passed proof covers the review")

	// The same refused proof under a review that does not need one passes.
	p.ExternalAttestations["review"] = withRego(p.ExternalAttestations["review"], regoAccept)
	pass, _, ext, err := runOptionalProof(t, w, p, []source.CollectionVerificationResult{proofCollection(t, w, "good", 7)})
	require.NoError(t, err)
	assert.True(t, pass, "%+v", ext.Rejected)
}

func withRego(ext ExternalAttestation, rego []byte) ExternalAttestation {
	ext.RegoPolicies = []RegoPolicy{{Module: rego, Name: "x.rego"}}
	return ext
}

func TestOptionalStepAndAttestationsFrom_Validate(t *testing.T) {
	w := newSignerWorld(t)
	cases := map[string]struct {
		edit func(p *Policy)
		want string
	}{
		"an optional step nothing reads": {func(p *Policy) {
			p.ExternalAttestations["review"] = func(e ExternalAttestation) ExternalAttestation { e.AttestationsFrom = nil; return e }(p.ExternalAttestations["review"])
		}, `optional step "proof" is read by no external's attestationsFrom`},
		"a step reads the optional step": {func(p *Policy) {
			s := p.Steps["push-metadata"]
			s.AttestationsFrom = []string{"proof"}
			p.Steps["push-metadata"] = s
		}, `step "push-metadata" reads optional step "proof"`},
		"a step takes artifacts from the optional step": {func(p *Policy) {
			s := p.Steps["push-metadata"]
			s.ArtifactsFrom = []string{"proof"}
			p.Steps["push-metadata"] = s
		}, `step "push-metadata" reads optional step "proof"`},
		"every step optional and no external required": {func(p *Policy) {
			s := p.Steps["push-metadata"]
			s.Optional = true
			p.Steps["push-metadata"] = s
			e := p.ExternalAttestations["review"]
			e.AttestationsFrom = []string{"proof", "push-metadata"}
			e.Required = false
			p.ExternalAttestations["review"] = e
		}, "every step is optional and no external is required"},
		"optional with appliesTo": {func(p *Policy) {
			s := p.Steps["proof"]
			s.AppliesTo = &StepAppliesTo{Class: "generated"}
			p.Steps["proof"] = s
		}, `optional step "proof" cannot also declare appliesTo`},
		"attestationsFrom without signerInput": {func(p *Policy) {
			e := p.ExternalAttestations["review"]
			e.SignerInput = false
			p.ExternalAttestations["review"] = e
		}, "attestationsFrom: needs signerInput"},
		"attestationsFrom names an unknown step": {func(p *Policy) {
			e := p.ExternalAttestations["review"]
			e.AttestationsFrom = []string{"proof", "nope"}
			p.ExternalAttestations["review"] = e
		}, `attestationsFrom: unknown step "nope"`},
		"attestationsFrom names a step twice": {func(p *Policy) {
			e := p.ExternalAttestations["review"]
			e.AttestationsFrom = []string{"proof", "proof"}
			p.ExternalAttestations["review"] = e
		}, `attestationsFrom: step "proof" is named twice`},
		"a step reads the external back": {func(p *Policy) {
			s := p.Steps["push-metadata"]
			s.ExternalFrom = []string{"review"}
			p.Steps["push-metadata"] = s
		}, "decided after the steps"},
		"attestationsFrom with subjectFrom": {func(p *Policy) {
			e := p.ExternalAttestations["review"]
			e.SubjectFrom = &SubjectFrom{Step: "push-metadata", Attestation: tsaScanType, Path: "x", Collection: "c", Product: "p"}
			p.ExternalAttestations["review"] = e
		}, "subjectFrom"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := optionalProofPolicy(w, regoAccept)
			c.edit(&p)
			err := p.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
		})
	}
	require.NoError(t, optionalProofPolicy(w, regoAccept).Validate())
}

// The lander's derived review policy: the required review external and the
// optional proof step, no required step. It validates and decides like
// Pushgate's: proven passes, unproven refuses.
func TestAttestationsFrom_ARequiredExternalOverOptionalStepsAlone(t *testing.T) {
	w := newSignerWorld(t)
	p := optionalProofPolicy(w, regoNeedsProof)
	delete(p.Steps, "push-metadata")
	require.NoError(t, p.Validate())
	env := mkExternalEnvelope(t, signerPredicateType, []byte(`{"verdict":"APPROVED"}`), w.leaf(t, nil, reviewerSPIFFE, ""))
	verify := func(proofs []source.CollectionVerificationResult) (bool, error) {
		ms := &stepAwareVerifiedSource{
			byStep:      map[string][]source.CollectionVerificationResult{"proof": proofs},
			byPredicate: map[string][]source.StatementEnvelope{signerPredicateType: {env}},
		}
		pass, _, _, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact", "sha256:" + tsaSubject}))
		return pass, err
	}
	pass, err := verify([]source.CollectionVerificationResult{proofCollection(t, w, "good", 7)})
	require.NoError(t, err)
	assert.True(t, pass)
	pass, err = verify(nil)
	assert.False(t, pass)
	require.Error(t, err)
}
