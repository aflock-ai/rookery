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
	"encoding/json"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// The example in the user documentation
// (site/website/src/content/docs/pushgate/watchpoint-policies.mdx): a policy v0.3
// step that applies to the review class "critical" and reads a change-approval
// external seeded by the commit. The external is optional on its own, so a change
// that touches no critical path needs no approval; the class step reads it, so a
// critical change does.

var classApprovalStepRego = []byte(`package classapprovalstep

deny[msg] {
	not input.external["change-approval"]
	msg := "this class needs a change approval by a person"
}
`)

func classApprovalPolicy(t *testing.T, key hsecKey) Policy {
	t.Helper()
	fn := []Functionary{{Type: "publickey", PublicKeyID: key.keyID}}
	pol := Policy{
		Expires:    metav1.Time{Time: time.Now().Add(time.Hour)},
		PublicKeys: map[string]PublicKey{key.keyID: {KeyID: key.keyID, Key: key.pem}},
		Steps: map[string]Step{
			"build": {Name: "build", Functionaries: fn, Attestations: []Attestation{{Type: hsecBuildType}}},
			"review": {
				Name: "review", Functionaries: fn,
				AppliesTo:    &StepAppliesTo{Class: "critical"},
				ExternalFrom: []string{"change-approval"},
				Attestations: []Attestation{{
					Type:         hsecBuildType,
					RegoPolicies: []RegoPolicy{{Name: "needs-approval", Module: classApprovalStepRego}},
				}},
			},
		},
		ExternalAttestations: map[string]ExternalAttestation{
			"change-approval": {
				Name: "change-approval", PredicateType: approvalType, Functionaries: fn, Required: false,
				RegoPolicies:  []RegoPolicy{{Name: "approved", Module: approvalRego}},
				CommitSubject: approvalCommitSubject,
			},
		},
	}
	raw, err := json.Marshal(pol)
	require.NoError(t, err)
	return decode(t, PolicyPredicateV03, raw)
}

func classApprovalVerify(t *testing.T, key hsecKey, scope ClassScope, withReview bool, approval []byte) bool {
	t.Helper()
	mem := source.NewMemorySource()
	require.NoError(t, mem.LoadEnvelope("C-build", hsecSign(t, key, hsecCorpus["C-build"])))
	if withReview {
		review := hsecSpec{ref: "C-review", step: "review", gits: hsecGitOf(hsecC, hsecP)}
		require.NoError(t, mem.LoadEnvelope("C-review", hsecSign(t, key, review)))
	}
	if approval != nil {
		env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(approval), dsse.SignWithSigners(key.signer))
		require.NoError(t, err)
		require.NoError(t, mem.LoadEnvelope("approval", env))
	}
	vs := source.NewVerifiedSource(mem, dsse.VerifyWithVerifiers(key.verifier))
	accepted, _, _, err := classApprovalPolicy(t, key).VerifyWithExternals(context.Background(),
		WithVerifiedSource(vs), WithSubjectDigests([]string{hsecC}), WithCommitBinding(hsecC), WithClassScope(scope))
	require.NoError(t, err)
	return accepted
}

func TestAClassStepReadsAChangeApprovalSeededByTheCommit(t *testing.T) {
	key := newHsecKey(t)
	critical := ClassScope{Classes: []string{"critical"}}

	require.True(t, classApprovalVerify(t, key, ClassScope{Classes: []string{"docs"}}, false, nil),
		"a change that touches no critical path needs no review step and no approval")
	require.True(t, classApprovalVerify(t, key, critical, true, approvalStatement(hsecC, "approve")),
		"a critical change with a person's approval of this commit passes")
	require.False(t, classApprovalVerify(t, key, critical, true, nil),
		"a critical change with no approval fails")
	require.False(t, classApprovalVerify(t, key, critical, true, approvalStatement(hsecC, "reject")),
		"a recorded rejection does not satisfy the step")
	require.False(t, classApprovalVerify(t, key, critical, true, approvalStatement(vsaBindingOther, "approve")),
		"an approval of another commit is not this commit's approval")
	require.False(t, classApprovalVerify(t, key, ClassScope{Classes: []string{"critical", "docs"}, Incomplete: true}, true, nil),
		"an incomplete change list applies the class, so the approval is demanded")
}
