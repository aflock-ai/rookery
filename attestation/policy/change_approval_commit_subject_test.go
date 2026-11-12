// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The change-approval attestor (plugins/attestors/change-approval) names its
// subjects "commitsha:<head>", "changes:<sha256>" and, for a sha1 head,
// "<Type>/commithash:<head>". The last is the only one commitSubject can
// declare (it must end in "/commithash:"), so it is what lets a verify seeded
// by the commit (--subjects sha1:<head>) find the approval.
const (
	approvalType          = "https://testifysec.com/attestations/change-approval/v0.1"
	approvalCommitSubject = approvalType + "/commithash:"
)

var approvalRego = []byte(`package approval

deny[msg] {
	input.decision != "approve"
	msg := sprintf("decision is %v, not approve", [input.decision])
}
`)

func approvalStatement(head, decision string) []byte {
	payload, err := json.Marshal(intoto.Statement{
		Type:          intoto.StatementType,
		PredicateType: approvalType,
		Subject: []intoto.Subject{
			{Name: "commitsha:" + head, Digest: map[string]string{"sha1": head}},
			{Name: approvalCommitSubject + head, Digest: map[string]string{"sha1": head}},
			{Name: "changes:" + strings.Repeat("c", 64), Digest: map[string]string{"sha256": strings.Repeat("c", 64)}},
		},
		Predicate: json.RawMessage(fmt.Sprintf(`{"decision":%q,"head_commit":%q}`, decision, head)),
	})
	if err != nil {
		panic(err)
	}
	return payload
}

func approvalPolicy(key hsecKey) Policy {
	ext := ExternalAttestation{
		Name: "change-approval", PredicateType: approvalType, Required: true,
		RegoPolicies:  []RegoPolicy{{Name: "approved", Module: approvalRego}},
		CommitSubject: approvalCommitSubject,
	}
	return vsaBindingPolicy(key, ext)
}

func TestChangeApprovalBindsThroughCommitSubject(t *testing.T) {
	for _, via := range vsaBindingVias {
		t.Run(via.name, func(t *testing.T) {
			// A valid approval for the commit satisfies the external.
			key := newHsecKey(t)
			accepted, ext, err := via.verify(t, key, approvalPolicy(key), vsaBindingCommit,
				map[string][]byte{"approval": approvalStatement(vsaBindingCommit, "approve")}, WithCommitBinding(vsaBindingCommit))
			require.NoError(t, err)
			assert.True(t, accepted)
			assert.Len(t, ext["change-approval"].Passed, 1)

			// A rejection for the commit is found, and refuses.
			accepted, ext, err = via.verify(t, key, approvalPolicy(key), vsaBindingCommit,
				map[string][]byte{"approval": approvalStatement(vsaBindingCommit, "reject")}, WithCommitBinding(vsaBindingCommit))
			assert.False(t, accepted)
			require.Error(t, err)
			require.Len(t, ext["change-approval"].Rejected, 1, "the rejection must be visible, not absent")
			assert.Contains(t, ext["change-approval"].Rejected[0].Reason.Error(), "decision is reject")

			// An approval for another commit is not this commit's approval.
			accepted, _, err = via.verify(t, key, approvalPolicy(key), vsaBindingCommit,
				map[string][]byte{"approval": approvalStatement(vsaBindingOther, "approve")}, WithCommitBinding(vsaBindingCommit))
			assert.False(t, accepted)
			var missing ErrMissingExternalAttestation
			require.ErrorAs(t, err, &missing)
		})
	}
}

// The bare "commitsha:" name is not a commit subject a policy can declare.
func TestChangeApprovalCommitshaNameIsNotDeclarable(t *testing.T) {
	assert.Error(t, cryptoutil.ValidateCommitSubjectPrefix("commitsha:"))
	assert.NoError(t, cryptoutil.ValidateCommitSubjectPrefix(approvalCommitSubject))
}
