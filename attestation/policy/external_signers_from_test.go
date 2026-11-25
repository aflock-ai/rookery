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

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signersFrom: a review must not be signed by whoever signed the push's own
// evidence. The external's rego reads that step's signers as the engine
// verified them (input.stepSigners.<step>), never a predicate's claim.

const (
	pusherSPIFFE   = "spiffe://platform.example/tenant/t/agent/pusher"
	reviewerSPIFFE = "spiffe://platform.example/tenant/t/agent/reviewer"
)

var regoNotThePusher = []byte(`
package test

pushers := {u | s := input.stepSigners["push-metadata"][_]; u := s.uris[_]}

deny[msg] {
	s := input.signers[_]
	u := s.uris[_]
	pushers[u]
	msg := sprintf("the reviewer %v signed the push", [u])
}

deny[msg] {
	count(pushers) == 0
	msg := "no verified signer of push-metadata"
}
`)

func signersFromPolicy(w signerWorld, rego []byte) Policy {
	return Policy{
		Expires: futureExpiry(),
		Roots:   map[string]Root{"root1": {Certificate: w.pem}},
		Steps: map[string]Step{
			"push-metadata": {
				Name:          "push-metadata",
				Functionaries: []Functionary{anyFunctionary("root1")},
				Attestations:  []Attestation{{Type: tsaScanType}},
			},
		},
		ExternalAttestations: map[string]ExternalAttestation{
			"review": {
				Name:          "review",
				PredicateType: signerPredicateType,
				Required:      true,
				SignerInput:   true,
				SignersFrom:   []string{"push-metadata"},
				Functionaries: []Functionary{anyFunctionary("root1")},
				RegoPolicies:  []RegoPolicy{{Module: rego, Name: "pusher.rego"}},
			},
		},
	}
}

// pushCollection is a push-metadata collection signed by v. ValidFunctionaries
// starts empty: the engine decides which signers match the step's functionary.
func pushCollection(t *testing.T, v cryptoutil.Verifier, claimed ...cryptoutil.Verifier) source.CollectionVerificationResult {
	t.Helper()
	c := timedCollection(t, "push-metadata", "gitoid:push-"+t.Name(), tsaScanType, v, "", 0)
	c.Verifiers = append([]cryptoutil.Verifier{v}, claimed...)
	c.ValidFunctionaries = nil
	return c
}

func runSignersFrom(t *testing.T, p Policy, pushes []source.CollectionVerificationResult, reviewer cryptoutil.Verifier) (bool, ExternalResult, error) {
	t.Helper()
	env := mkExternalEnvelope(t, signerPredicateType, []byte(`{"verdict":"APPROVED"}`), reviewer)
	ms := &stepAwareVerifiedSource{
		byStep:      map[string][]source.CollectionVerificationResult{"push-metadata": pushes},
		byPredicate: map[string][]source.StatementEnvelope{signerPredicateType: {env}},
	}
	pass, _, ext, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact", "sha256:" + tsaSubject}))
	return pass, ext["review"], err
}

func TestSignersFrom_AReviewerWhoDidNotPushPasses(t *testing.T) {
	w := newSignerWorld(t)
	pass, ext, err := runSignersFrom(t, signersFromPolicy(w, regoNotThePusher),
		[]source.CollectionVerificationResult{pushCollection(t, w.leaf(t, nil, pusherSPIFFE, ""))}, w.leaf(t, nil, reviewerSPIFFE, ""))
	require.NoError(t, err)
	assert.True(t, pass, "%+v", ext.Rejected)
	assert.Len(t, ext.Passed, 1)
}

func TestSignersFrom_TheReviewerWhoPushedIsRefused(t *testing.T) {
	w := newSignerWorld(t)
	pushes := []source.CollectionVerificationResult{
		pushCollection(t, w.leaf(t, nil, pusherSPIFFE, "")),
		// A second push-metadata of the same head, signed later by the reviewer.
		pushCollection(t, w.leaf(t, nil, reviewerSPIFFE, "")),
	}
	pass, ext, err := runSignersFrom(t, signersFromPolicy(w, regoNotThePusher), pushes, w.leaf(t, nil, reviewerSPIFFE, ""))
	assert.False(t, pass)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "signed the push")
	assert.Empty(t, ext.Passed)
}

// Only signers the step's functionary accepted are pushers: a signature from
// another CA on the collection, or a predicate naming someone, is not.
func TestSignersFrom_OnlyVerifiedFunctionarySignersCount(t *testing.T) {
	w := newSignerWorld(t)
	other := newSignerWorld(t)
	reviewer := w.leaf(t, nil, reviewerSPIFFE, "")
	// The reviewer's identity on a certificate the policy's root did not issue.
	claimed := other.leaf(t, nil, reviewerSPIFFE, "")
	pass, ext, err := runSignersFrom(t, signersFromPolicy(w, regoNotThePusher),
		[]source.CollectionVerificationResult{pushCollection(t, w.leaf(t, nil, pusherSPIFFE, ""), claimed)}, reviewer)
	require.NoError(t, err)
	assert.True(t, pass, "an unverified signer is not a pusher: %+v", ext.Rejected)

	// No push-metadata passed: the rule sees an empty list, not a missing key.
	pass, _, err = runSignersFrom(t, signersFromPolicy(w, regoNotThePusher), nil, reviewer)
	assert.False(t, pass)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no verified signer of push-metadata")
}

func TestSignersFrom_Validate(t *testing.T) {
	w := newSignerWorld(t)
	for name, c := range map[string]struct {
		edit func(p *Policy)
		want string
	}{
		"no signerInput": {func(p *Policy) {
			e := p.ExternalAttestations["review"]
			e.SignerInput = false
			p.ExternalAttestations["review"] = e
		}, "needs signerInput"},
		"unknown step": {func(p *Policy) {
			e := p.ExternalAttestations["review"]
			e.SignersFrom = []string{"nope"}
			p.ExternalAttestations["review"] = e
		}, `unknown step "nope"`},
		"repeated step": {func(p *Policy) {
			e := p.ExternalAttestations["review"]
			e.SignersFrom = []string{"push-metadata", "push-metadata"}
			p.ExternalAttestations["review"] = e
		}, "named twice"},
		"a step reads it": {func(p *Policy) {
			s := p.Steps["push-metadata"]
			s.ExternalFrom = []string{"review"}
			p.Steps["push-metadata"] = s
		}, "decided after the steps"},
	} {
		p := signersFromPolicy(w, regoNotThePusher)
		c.edit(&p)
		err := p.Validate()
		if assert.Error(t, err, name) {
			assert.Contains(t, err.Error(), c.want, name)
		}
	}
	require.NoError(t, signersFromPolicy(w, regoNotThePusher).Validate())
}

// The input key is engine-owned: a predicate field named stepSigners never
// reaches input.stepSigners, and an external without signersFrom has none.
func TestSignersFrom_InputIsEngineOwned(t *testing.T) {
	w := newSignerWorld(t)
	probe := []byte(`
package test
deny[msg] {
	input.stepSigners["push-metadata"][_].uris[_] == "spiffe://forged"
	msg := "a predicate reached input.stepSigners"
}
deny[msg] {
	not input.stepSigners
	msg := "no stepSigners"
}`)
	env := mkExternalEnvelope(t, signerPredicateType, []byte(`{"stepSigners":{"push-metadata":[{"uris":["spiffe://forged"]}]}}`), w.leaf(t, nil, reviewerSPIFFE, ""))
	ms := &stepAwareVerifiedSource{
		byStep:      map[string][]source.CollectionVerificationResult{"push-metadata": {pushCollection(t, w.leaf(t, nil, pusherSPIFFE, ""))}},
		byPredicate: map[string][]source.StatementEnvelope{signerPredicateType: {env}},
	}
	pass, _, ext, err := signersFromPolicy(w, probe).VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact", "sha256:" + tsaSubject}))
	require.NoError(t, err)
	assert.True(t, pass, "%+v", ext["review"].Rejected)

	ctx := externalSignerContext(ExternalAttestation{SignerInput: true}, nil, map[string]StepResult{"push-metadata": {}})
	_, has := ctx[stepSignersContextKey]
	assert.False(t, has, "an external without signersFrom reads no step's signers")
}
