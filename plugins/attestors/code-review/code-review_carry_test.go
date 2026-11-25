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

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// carry is a validity review: the person's approval of head A still holds on
// the rebased head B. It is a v0.3 statement with scope carry.
func carry(mut func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		m["scope"] = ScopeCarry
		m["carriedFrom"] = map[string]any{"head": strings.Repeat("c", 40), "base": strings.Repeat("d", 40), "approval": strings.Repeat("f", 64)}
		m["interdiffDigest"] = strings.Repeat("9", 64)
		m["mechanical"] = map[string]any{"eligible": true, "ruleVersion": "carry-mech/v1", "rangeDiffDigest": strings.Repeat("8", 64)}
		if mut != nil {
			mut(m)
		}
	}
}

func TestCarryIsV03Only(t *testing.T) {
	assert.ErrorContains(t, New().Load(result(carry(nil))), "v0.3 is not enabled")
	assert.ErrorContains(t, New(WithV02()).Load(result(carry(nil))), "v0.3 is not enabled")
}

func TestCarryIsSignedAsV03OnB(t *testing.T) {
	a := New(WithV03())
	require.NoError(t, a.Load(result(carry(nil))))
	assert.Equal(t, TypeV03, a.Type(), "a carry is never signed under a type an older gate binds")
	assert.Equal(t, ScopeCarry, a.Scope)
	require.NotNil(t, a.CarriedFrom)
	assert.Equal(t, strings.Repeat("c", 40), a.CarriedFrom.Head)
	head := strings.Repeat("a", 40)
	subjects := a.Subjects()
	require.Len(t, subjects, 1)
	assert.Equal(t, head, subjects[TypeV03+"/commithash:"+head][cryptoutil.DigestValue{Hash: crypto.SHA1}],
		"the subject is the rebased head B; A is in the predicate only")

	factory, ok := attestation.FactoryByType(TypeV03)
	require.True(t, ok)
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	typed := factory()
	require.NoError(t, json.Unmarshal(raw, typed))
	assert.Equal(t, "carry-mech/v1", typed.(*Attestor).Mechanical.RuleVersion)
}

// A CHANGED verdict (CHANGES_REQUESTED) and an INCOMPLETE run are recorded; an
// APPROVED carry over a mechanical gate that refused is not a result the runner
// produces: the validator may veto the gate, never override it.
func TestCarryVerdicts(t *testing.T) {
	for _, v := range []string{VerdictChangesRequested, VerdictIncomplete} {
		require.NoError(t, New(WithV03()).Load(result(carry(func(m map[string]any) { m["verdict"] = v }))), v)
	}
	err := New(WithV03()).Load(result(carry(func(m map[string]any) {
		m["mechanical"] = map[string]any{"eligible": false, "ruleVersion": "carry-mech/v1", "rangeDiffDigest": strings.Repeat("8", 64)}
	})))
	assert.ErrorContains(t, err, "mechanical gate refused")
	require.NoError(t, New(WithV03()).Load(result(carry(func(m map[string]any) {
		m["verdict"] = VerdictChangesRequested
		m["mechanical"] = map[string]any{"eligible": false, "ruleVersion": "carry-mech/v1", "rangeDiffDigest": strings.Repeat("8", 64)}
	}))), "a refused gate with a CHANGED verdict is recorded")
}

func TestCarryRefusesMalformed(t *testing.T) {
	cases := []struct {
		name string
		mut  func(map[string]any)
		want string
	}{
		{"scope carry without carriedFrom", func(m map[string]any) { delete(m, "carriedFrom") }, "scope carry needs carriedFrom"},
		{"carriedFrom with scope full", func(m map[string]any) { m["scope"] = ScopeFull }, "only for scope carry"},
		{"carriedFrom null", func(m map[string]any) { m["carriedFrom"] = nil }, "carriedFrom is null"},
		{"short approved head", func(m map[string]any) { m["carriedFrom"].(map[string]any)["head"] = "abc" }, "carriedFrom.head"},
		{"approved head is B", func(m map[string]any) { m["carriedFrom"].(map[string]any)["head"] = strings.Repeat("a", 40) }, "carriedFrom.head is the reviewed head"},
		{"bad base", func(m map[string]any) { m["carriedFrom"].(map[string]any)["base"] = "" }, "carriedFrom.base"},
		{"bad approval gitoid", func(m map[string]any) { m["carriedFrom"].(map[string]any)["approval"] = strings.Repeat("f", 40) }, "carriedFrom.approval"},
		{"unknown carriedFrom member", func(m map[string]any) { m["carriedFrom"].(map[string]any)["landed"] = true }, "unknown field"},
		{"no interdiff digest", func(m map[string]any) { delete(m, "interdiffDigest") }, "interdiffDigest"},
		{"no mechanical", func(m map[string]any) { delete(m, "mechanical") }, "mechanical"},
		{"mechanical eligible unstated", func(m map[string]any) {
			m["mechanical"] = map[string]any{"ruleVersion": "carry-mech/v1", "rangeDiffDigest": strings.Repeat("8", 64)}
		}, "mechanical.eligible must be true or false"},
		{"no rule version", func(m map[string]any) { m["mechanical"].(map[string]any)["ruleVersion"] = "" }, "mechanical.ruleVersion"},
		{"bad range-diff digest", func(m map[string]any) { m["mechanical"].(map[string]any)["rangeDiffDigest"] = "x" }, "mechanical.rangeDiffDigest"},
		{"carry with excluded files", func(m map[string]any) {
			m["excluded"] = []any{map[string]any{"path": "a", "blob": strings.Repeat("e", 40)}}
		}, "a carry review reads the whole interdiff"},
		{"an empty interdiff digest alone on a full review", func(m map[string]any) {
			m["scope"] = ScopeFull
			delete(m, "carriedFrom")
			delete(m, "mechanical")
			m["interdiffDigest"] = ""
		}, "only for scope carry"},
		{"a differently cased interdiff digest on a full review", func(m map[string]any) {
			m["scope"] = ScopeFull
			delete(m, "carriedFrom")
			delete(m, "mechanical")
			delete(m, "interdiffDigest")
			m["InterdiffDigest"] = strings.Repeat("9", 64)
		}, "only for scope carry"},
		{"interdiff digest on a full review", func(m map[string]any) {
			m["scope"] = ScopeFull
			delete(m, "carriedFrom")
		}, "only for scope carry"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.ErrorContains(t, New(WithV03()).Load(result(carry(c.mut))), c.want)
		})
	}
}

// A person approves a head; they never sign a carry.
func TestCarryPersonApprovalCannotCarry(t *testing.T) {
	err := New(WithV03()).Load(humanResult(func(m map[string]any) {
		m["carriedFrom"] = map[string]any{"head": strings.Repeat("c", 40), "base": strings.Repeat("d", 40), "approval": strings.Repeat("f", 64)}
	}))
	assert.ErrorContains(t, err, `approval field "carriedFrom"`)
	err = New(WithV03()).Load(humanResult(func(m map[string]any) { m["scope"] = ScopeCarry }))
	assert.ErrorContains(t, err, "scope")
}
