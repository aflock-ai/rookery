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

package code_review

import (
	"crypto"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A result as `jade review worker-run` prints it (judge,
// jade/internal/reviewworker: Result). The fields the formal model fixes in
// `Direct.run` are fixed here too: config.source default-branch, no shell
// tool, read-only sandbox, diff inline, no checkout, scope full.
func result(mut func(map[string]any)) []byte {
	sha := func(c byte) string { return strings.Repeat(string(c), 40) }
	d := func(c byte) string { return strings.Repeat(string(c), 64) }
	m := map[string]any{
		"head": sha('a'), "base": sha('b'), "verdict": "APPROVED", "severity": "clean", "scope": "full",
		"config":           map[string]any{"source": "default-branch", "mainSha": sha('b'), "promptDigest": d('1'), "rubricDigest": d('2'), "model": "gpt-6-astra", "effort": "xhigh"},
		"execution":        map[string]any{"shellTool": false, "sandbox": "read-only", "diffInline": true, "checkout": "none"},
		"reviewer":         map[string]any{"account": "codex001@testifysec.com", "session": "sess-9"},
		"requester":        map[string]any{"agent": "ace", "session": "s-0"},
		"transcriptDigest": d('3'), "findingsDigest": d('4'), "codexExit": 0, "reason": "", "diffBytes": 99,
		"worker": "mint-1", "startedAt": 1790874534, "finishedAt": 1790874709, "phases": map[string]int{"diff": 1, "config": 0, "codex": 170, "total": 175},
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func TestLoadRecordsTheRunnerResultFieldForField(t *testing.T) {
	a := New()
	require.NoError(t, a.Load(result(nil)))
	assert.Equal(t, strings.Repeat("a", 40), a.Head)
	assert.Equal(t, "APPROVED", a.Verdict)
	assert.Equal(t, "default-branch", a.Config.Source)
	assert.Equal(t, "gpt-6-astra", a.Config.Model)
	assert.False(t, a.Execution.ShellTool)
	assert.Equal(t, "read-only", a.Execution.Sandbox)
	assert.Equal(t, "sess-9", a.Reviewer.Session)
	assert.Equal(t, "ace", a.Requester.Agent)
	assert.Equal(t, 170, a.Phases["codex"])
	subjects := a.Subjects()
	assert.Equal(t, "2026-10-01T17:11:49Z", a.TimeVerified, "timeVerified is finishedAt as RFC 3339")
	// One subject, the head, under the commitSubject prefix a policy external
	// declares, carrying the git object id as its sha1. Base and main are not
	// subjects: a digest search must never find this review as evidence about
	// another commit.
	head := strings.Repeat("a", 40)
	require.Len(t, subjects, 1)
	assert.Equal(t, head, subjects["https://aflock.ai/attestations/code-review/v0.1/commithash:"+head][cryptoutil.DigestValue{Hash: crypto.SHA1}])
	assert.True(t, a.Export(), "the review is its own statement, not a collection member")
	assert.Equal(t, Name, a.Name())
	assert.Equal(t, Type, a.Type())
}

// INCOMPLETE and CHANGES_REQUESTED are recorded as they are: the policy
// refuses them, the attestor does not hide them.
func TestLoadKeepsNonApprovingVerdicts(t *testing.T) {
	for _, v := range []string{"CHANGES_REQUESTED", "INCOMPLETE"} {
		a := New()
		require.NoError(t, a.Load(result(func(m map[string]any) { m["verdict"] = v; m["scope"] = "partial"; m["reason"] = "diff_over_cap" })))
		assert.Equal(t, v, a.Verdict)
		assert.Equal(t, "partial", a.Scope)
	}
}

// The shape checks: each malformed field is refused on its own. These are
// the model's domain (Sha, Digest, Verdict, ConfigSource), not its policy.
func TestLoadRefusesMalformedResults(t *testing.T) {
	cases := map[string]func(map[string]any){
		"head not 40-hex":       func(m map[string]any) { m["head"] = "abc" },
		"base not 40-hex":       func(m map[string]any) { m["base"] = "" },
		"main not 40-hex":       func(m map[string]any) { m["config"].(map[string]any)["mainSha"] = "main" },
		"unknown verdict":       func(m map[string]any) { m["verdict"] = "LGTM" },
		"unknown scope":         func(m map[string]any) { m["scope"] = "delta" },
		"config from requester": func(m map[string]any) { m["config"].(map[string]any)["source"] = "requester-tree" },
		"config from pr head":   func(m map[string]any) { m["config"].(map[string]any)["source"] = "pr-head" },
		"prompt digest not hex": func(m map[string]any) { m["config"].(map[string]any)["promptDigest"] = "xyz" },
		"no model":              func(m map[string]any) { m["config"].(map[string]any)["model"] = "" },
		"findings digest short": func(m map[string]any) { m["findingsDigest"] = "abcd" },
		"no reviewer session":   func(m map[string]any) { m["reviewer"].(map[string]any)["session"] = "" },
		"approved over partial": func(m map[string]any) { m["scope"] = "partial" },
		"no finished time":      func(m map[string]any) { m["finishedAt"] = 0 },
		"unknown field":         func(m map[string]any) { m["servedModel"] = "x" },
		"not json":              nil,
	}
	for name, mut := range cases {
		a := New()
		var raw []byte
		if mut == nil {
			raw = []byte("{not json")
		} else {
			raw = result(mut)
		}
		err := a.Load(raw)
		assert.Error(t, err, name)
		assert.Empty(t, a.Head, "%s: a refused result must leave the predicate empty", name)
	}
}

// Attest without a result file is a plain error, never an empty predicate.
func TestAttestNeedsAResultFile(t *testing.T) {
	t.Setenv(ResultEnv, "")
	a := New()
	err := a.Attest(nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no result file")
}

// A person's approval (docs/design/planned/review-human-approval.md): the same
// predicate type, with an approval block instead of the worker's configuration.
// What makes it a person's is the certificate that signs it, which the policy
// reads; the attestor only records the shape.
func humanResult(mut func(map[string]any)) []byte {
	m := map[string]any{
		"head": strings.Repeat("a", 40), "verdict": "APPROVED", "severity": "clean", "scope": "full",
		"approval":   map[string]any{"kind": "review", "reason": "read the diff; the finding is a false positive"},
		"finishedAt": 1790874709,
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func TestLoadRecordsAPersonsApproval(t *testing.T) {
	a := New()
	require.NoError(t, a.Load(humanResult(nil)))
	require.NotNil(t, a.Approval)
	assert.Equal(t, "review", a.Approval.Kind)
	assert.Equal(t, "read the diff; the finding is a false positive", a.Approval.Reason)
	assert.Equal(t, "APPROVED", a.Verdict)
	assert.Equal(t, "2026-10-01T17:11:49Z", a.TimeVerified)
	head := strings.Repeat("a", 40)
	subjects := a.Subjects()
	require.Len(t, subjects, 1)
	assert.Equal(t, head, subjects["https://aflock.ai/attestations/code-review/v0.1/commithash:"+head][cryptoutil.DigestValue{Hash: crypto.SHA1}],
		"the approval is bound to the exact head like a worker's review")
	assert.True(t, a.Export())
}

func TestLoadAPersonsBypassIsRecorded(t *testing.T) {
	a := New()
	require.NoError(t, a.Load(humanResult(func(m map[string]any) {
		m["approval"] = map[string]any{"kind": "bypass", "reason": "the review worker is down and this is a hotfix"}
		m["scope"] = "none"
	})))
	assert.Equal(t, "bypass", a.Approval.Kind)
	assert.Equal(t, "none", a.Scope)
}

func TestLoadRefusesAnApprovalThatCannotDescribeOne(t *testing.T) {
	for name, mut := range map[string]func(map[string]any){
		"unknown kind":     func(m map[string]any) { m["approval"] = map[string]any{"kind": "stamp", "reason": "r"} },
		"no reason":        func(m map[string]any) { m["approval"] = map[string]any{"kind": "review"} },
		"blank reason":     func(m map[string]any) { m["approval"] = map[string]any{"kind": "review", "reason": "   "} },
		"approval not obj": func(m map[string]any) { m["approval"] = "yes" },
		"head not a sha":   func(m map[string]any) { m["head"] = "HEAD" },
		"no head":          func(m map[string]any) { delete(m, "head") },
		"no verdict":       func(m map[string]any) { delete(m, "verdict") },
		"no severity":      func(m map[string]any) { delete(m, "severity") },
		"no finishedAt":    func(m map[string]any) { delete(m, "finishedAt") },
		"bad verdict":      func(m map[string]any) { m["verdict"] = "LGTM" },
		"unknown field":    func(m map[string]any) { m["approvedBy"] = "cole@example.com" },
		"base not a sha":   func(m map[string]any) { m["base"] = "main" },
	} {
		assert.Error(t, New().Load(humanResult(mut)), name)
	}
}

// The approval shape is chosen by the presence of the block, so a worker's
// result that carries one is held to the person's shape: the configuration,
// execution and session fields it carries are unknown there and refused.
func TestAnApprovalDoesNotWeakenTheWorkerShape(t *testing.T) {
	assert.Error(t, New().Load(result(func(m map[string]any) { m["approval"] = map[string]any{"kind": "review", "reason": "x"} })),
		"a worker result with an approval block carries fields the person's shape does not know")
}
