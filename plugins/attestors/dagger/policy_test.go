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

package dagger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The example policy the attestor's doc prints, run through cilock's own rego
// evaluator against the predicate each recorded fixture produces.
func TestExamplePolicyAdmitsGoodRunsAndRefusesTheRest(t *testing.T) {
	module, err := os.ReadFile(filepath.Join("testdata", "policy", "go-tests-ran.rego"))
	require.NoError(t, err)
	rules := []policy.RegoPolicy{{Name: "dagger-go-tests", Module: module}}

	cases := []struct {
		scenario string
		refusal  string // "" admits
	}{
		{"cold", ""},
		{"warm", ""},
		{"fail", "check failed"},
		{"testsoff", "no go/packages/tests/test check"},
		{"zero", "dagger ran zero checks"},
	}
	for _, tc := range cases {
		t.Run(tc.scenario, func(t *testing.T) {
			a, done := runUnderCilock(t, tc.scenario)
			require.NoError(t, done.Error)
			err := policy.EvaluateRegoPolicy(a, rules)
			if tc.refusal == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.refusal)
		})
	}

	// The fail case names the failing tests too.
	a, _ := runUnderCilock(t, "fail")
	err = policy.EvaluateRegoPolicy(a, rules)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TestSpecOrdering: fail")

	// An attestation from a run that sent no trace is refused.
	assert.Error(t, policy.EvaluateRegoPolicy(New(), rules))
}

// The doc prints the policy verbatim; this keeps the two from drifting.
func TestDocPrintsTheTestedPolicy(t *testing.T) {
	module, err := os.ReadFile(filepath.Join("testdata", "policy", "go-tests-ran.rego"))
	require.NoError(t, err)
	doc, err := os.ReadFile(filepath.Join("..", "..", "..", "attestation", "detection", "docs", "dagger.doc.md"))
	require.NoError(t, err)
	assert.Contains(t, string(doc), "```rego\n"+strings.TrimRight(string(module), "\n")+"\n```")
}
