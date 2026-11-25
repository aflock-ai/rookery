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

// v0.4: a worker result plus the signed residual decisions the reviewer was
// given (judge docs/design/planned/review-residual-decisions.md).
func v04(mut func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		m["decisions"] = []any{
			map[string]any{"id": "RD-0001", "gitoid": strings.Repeat("d", 64)},
			map[string]any{"id": "RD-0002", "gitoid": strings.Repeat("e", 64)},
		}
		if mut != nil {
			mut(m)
		}
	}
}

func TestV04IsOffByDefault(t *testing.T) {
	assert.ErrorContains(t, New().Load(result(v04(nil))), "v0.4 is not enabled")
	assert.ErrorContains(t, New(WithV02(), WithV03()).Load(result(v04(nil))), "v0.4 is not enabled",
		"an older switch does not admit a v0.4 field")
}

func TestV04ResultIsSignedAsV04(t *testing.T) {
	a := New(WithV04())
	require.NoError(t, a.Load(result(v04(nil))))
	assert.Equal(t, TypeV04, a.Type())
	require.Len(t, a.Decisions, 2)
	assert.Equal(t, Decision{ID: "RD-0001", Gitoid: strings.Repeat("d", 64)}, a.Decisions[0])
	head := strings.Repeat("a", 40)
	subjects := a.Subjects()
	require.Len(t, subjects, 1)
	assert.Equal(t, head, subjects[TypeV04+"/commithash:"+head][cryptoutil.DigestValue{Hash: crypto.SHA1}])
	out, err := json.Marshal(a)
	require.NoError(t, err)
	var pred map[string]any
	require.NoError(t, json.Unmarshal(out, &pred))
	require.Len(t, pred["decisions"], 2)
}

// v0.4 is the newest type present, and every older field still needs its own switch.
func TestV04CarriesOlderFields(t *testing.T) {
	raw := result(v02(v03(v04(nil))))
	assert.ErrorContains(t, New(WithV04()).Load(raw), "not enabled")
	a := New(WithV02(), WithV03(), WithV04())
	require.NoError(t, a.Load(raw))
	assert.Equal(t, TypeV04, a.Type())
}

func TestV04WithoutDecisionsStaysOlder(t *testing.T) {
	a := New(WithV04())
	require.NoError(t, a.Load(result(nil)))
	assert.Equal(t, Type, a.Type())
	assert.Nil(t, a.Decisions)
}

func TestV04RefusesMalformedDecisions(t *testing.T) {
	d := func(id, g string) map[string]any { return map[string]any{"id": id, "gitoid": g} }
	g := strings.Repeat("d", 64)
	cases := []struct {
		name string
		val  any
		want string
	}{
		{"null", nil, "decisions is null"},
		{"empty", []any{}, "decisions is empty"},
		{"bad id", []any{d("RD-1", g)}, "not RD-NNNN"},
		{"no id", []any{map[string]any{"gitoid": g}}, "not RD-NNNN"},
		{"short gitoid", []any{d("RD-0001", "abc")}, "64-hex gitoid"},
		{"upper gitoid", []any{d("RD-0001", strings.Repeat("D", 64))}, "64-hex gitoid"},
		{"repeated id", []any{d("RD-0001", g), d("RD-0001", strings.Repeat("e", 64))}, "listed twice"},
		{"repeated gitoid", []any{d("RD-0001", g), d("RD-0002", g)}, "listed twice"},
		{"unknown member", []any{map[string]any{"id": "RD-0001", "gitoid": g, "text": "x"}}, "unknown field"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := New(WithV04()).Load(result(func(m map[string]any) { m["decisions"] = c.val }))
			assert.ErrorContains(t, err, c.want)
		})
	}
}

// A decision is something a worker's review relied on; a person's approval
// never carries one.
func TestV04PersonApprovalCannotCarryDecisions(t *testing.T) {
	err := New(WithV04()).Load(humanResult(func(m map[string]any) {
		m["decisions"] = []any{map[string]any{"id": "RD-0001", "gitoid": strings.Repeat("d", 64)}}
	}))
	assert.ErrorContains(t, err, `approval field "decisions"`)
}

func TestV04Decodes(t *testing.T) {
	factory, ok := attestation.FactoryByType(TypeV04)
	require.True(t, ok, "a v0.4 statement decodes with the code-review attestor")
	a := New(WithV04())
	require.NoError(t, a.Load(result(v04(nil))))
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	typed := factory()
	require.NoError(t, json.Unmarshal(raw, typed))
	assert.Len(t, typed.(*Attestor).Decisions, 2)
}

// A carry review is signed only as v0.3, so a carry that lists decisions is
// refused rather than signed as v0.4. A worker review with lineage and
// decisions is v0.4: v0.4 is v0.3 plus decisions.
func TestV04WithCarryAndLineage(t *testing.T) {
	assert.ErrorContains(t, New(WithV03(), WithV04()).Load(result(carry(v04(nil)))), "decisions is not for scope carry")
	a := New(WithV03(), WithV04())
	require.NoError(t, a.Load(result(v04(func(m map[string]any) {
		m["lineage"] = map[string]any{"branch": "feat/x"}
	}))))
	assert.Equal(t, TypeV04, a.Type())
	require.NotNil(t, a.Lineage)
	assert.Equal(t, "feat/x", a.Lineage.Branch)
}
