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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
)

// The laptop and worker tutorial publishes a chain.rego that customers copy.
// It runs here, read from the page itself, through the verifier's own Rego
// evaluator, so the published policy cannot drift from what it claims: it
// admits a clean, verified, matching pair and refuses every other shape.

const tutorialGitType = "https://aflock.ai/attestations/git/v0.1"

type tutorialGitAttestor struct{ data map[string]interface{} }

func (a *tutorialGitAttestor) Name() string                                   { return "git" }
func (a *tutorialGitAttestor) Type() string                                   { return tutorialGitType }
func (a *tutorialGitAttestor) RunType() attestation.RunType                   { return "test" }
func (a *tutorialGitAttestor) Attest(_ *attestation.AttestationContext) error { return nil }
func (a *tutorialGitAttestor) Schema() *jsonschema.Schema                     { return nil }
func (a *tutorialGitAttestor) MarshalJSON() ([]byte, error)                   { return json.Marshal(a.data) }

func tutorialChainRego(t *testing.T) []byte {
	t.Helper()
	page := filepath.Join("..", "..", "site", "docs", "tutorials", "agent-on-laptop-rings-on-worker.md")
	raw, err := os.ReadFile(page) //nolint:gosec // a fixed path in this repository
	if err != nil {
		t.Fatalf("read the tutorial: %v", err)
	}
	_, rest, ok := strings.Cut(string(raw), "```rego\n")
	if !ok {
		t.Fatal("the tutorial has no rego block")
	}
	module, _, ok := strings.Cut(rest, "```")
	if !ok {
		t.Fatal("the tutorial's rego block is not closed")
	}
	return []byte(module)
}

func TestTutorialChainRegoAdmitsOnlyAVerifiedCleanMatchingPair(t *testing.T) {
	module := tutorialChainRego(t)
	git := func(fields map[string]interface{}) map[string]interface{} {
		d := map[string]interface{}{"commithash": "115be760", "commithashverified": true, "treehash": "b036250e"}
		for k, v := range fields {
			if v == nil {
				delete(d, k)
			} else {
				d[k] = v
			}
		}
		return d
	}
	for _, tc := range []struct {
		name      string
		bob, carl map[string]interface{}
		admit     bool
	}{
		{name: "clean verified matching pair", bob: git(nil), carl: git(nil), admit: true},
		{name: "explicit empty status is clean", bob: git(nil), carl: git(map[string]interface{}{"status": map[string]interface{}{}}), admit: true},
		{name: "carl's binding unverified", bob: git(nil), carl: git(map[string]interface{}{"commithashverified": nil})},
		{name: "carl's binding verified false", bob: git(nil), carl: git(map[string]interface{}{"commithashverified": false})},
		{name: "bob's binding unverified", bob: git(map[string]interface{}{"commithashverified": nil}), carl: git(nil)},
		{name: "another commit", bob: git(map[string]interface{}{"commithash": "0123abcd"}), carl: git(nil)},
		{name: "another tree", bob: git(map[string]interface{}{"treehash": "ffff0000"}), carl: git(nil)},
		{name: "dirty worker tree", bob: git(nil), carl: git(map[string]interface{}{"status": map[string]interface{}{"a.txt": map[string]interface{}{"worktree": "modified"}}})},
		// Every non-object status is refused, not only the ones a rule names:
		// `not input.attestation.status` alone admitted false.
		{name: "status false", bob: git(nil), carl: git(map[string]interface{}{"status": false})},
		{name: "status null", bob: git(nil), carl: git(map[string]interface{}{"status": json.RawMessage("null")})},
		{name: "status a string", bob: git(nil), carl: git(map[string]interface{}{"status": "clean"})},
		{name: "status an empty string", bob: git(nil), carl: git(map[string]interface{}{"status": ""})},
		{name: "status zero", bob: git(nil), carl: git(map[string]interface{}{"status": 0})},
		{name: "status an empty list", bob: git(nil), carl: git(map[string]interface{}{"status": []interface{}{}})},
		{name: "carl's binding verified as a string", bob: git(nil), carl: git(map[string]interface{}{"commithashverified": "true"})},
		{name: "bob's binding verified as a number", bob: git(map[string]interface{}{"commithashverified": 1}), carl: git(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stepCtx := map[string]interface{}{
				"push-metadata": map[string]interface{}{
					tutorialGitType: tc.bob,
					"collections": []interface{}{map[string]interface{}{
						"name": "push-metadata", "attestations": map[string]interface{}{tutorialGitType: tc.bob},
					}},
				},
			}
			err := EvaluateRegoPolicy(&tutorialGitAttestor{data: tc.carl},
				[]RegoPolicy{{Module: module, Name: "chain.rego"}}, stepCtx)
			if tc.admit && err != nil {
				t.Fatalf("the tutorial's policy refused a sound pair: %v", err)
			}
			if !tc.admit && err == nil {
				t.Fatal("the tutorial's policy admitted a pair it must refuse")
			}
		})
	}
}
