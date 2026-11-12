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

package policyverify

import (
	"errors"
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/require"
)

// A rejected external that the policy does not require fails the verify
// through a step that reads it. The generic "policy verification failed" said
// nothing about why, so the rejection is named: which external, and the rule's
// own message (the verdict, for example).
func TestExternalRejectionLinesNameTheExternalAndTheRule(t *testing.T) {
	results := map[string]policy.ExternalResult{
		"zeta": {Name: "zeta"},
		"code-review": {
			Name: "code-review",
			Rejected: []policy.RejectedExternal{
				{Reason: errors.New(`rego policy "review" denied: review verdict CHANGES_REQUESTED`)},
			},
		},
		"change-approval": {
			Name:    "change-approval",
			Unbound: []policy.RejectedExternal{{Reason: errors.New("is bound to commit aaa, not bbb")}},
		},
	}
	require.Equal(t, []string{
		`external attestation "change-approval" was found but is not bound to the commit: is bound to commit aaa, not bbb`,
		`external attestation "code-review" was rejected: rego policy "review" denied: review verdict CHANGES_REQUESTED`,
	}, externalRejectionLines(results))
	require.Empty(t, externalRejectionLines(nil))
}
