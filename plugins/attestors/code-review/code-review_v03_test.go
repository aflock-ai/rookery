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

// v0.3: a worker result plus the generated files the runner left out of the
// diff the reviewer read, each with the blob the head holds there.
func v03(mut func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		m["excluded"] = []any{
			map[string]any{"path": "formal/landing-rules/generated/vectors.v2.json", "blob": strings.Repeat("e", 40)},
			map[string]any{"path": "formal/landing-rules/generated/old.json", "blob": strings.Repeat("0", 40)},
		}
		if mut != nil {
			mut(m)
		}
	}
}

func TestV03IsOffByDefault(t *testing.T) {
	assert.ErrorContains(t, New().Load(result(v03(nil))), "v0.3 is not enabled")
	assert.ErrorContains(t, New(WithV02()).Load(result(v03(nil))), "v0.3 is not enabled",
		"the v0.2 switch does not admit a v0.3 field")
}

func TestV03ResultIsSignedAsV03(t *testing.T) {
	a := New(WithV03())
	require.NoError(t, a.Load(result(v03(nil))))
	assert.Equal(t, TypeV03, a.Type())
	require.Len(t, a.Excluded, 2)
	assert.Equal(t, "formal/landing-rules/generated/vectors.v2.json", a.Excluded[0].Path)
	assert.Equal(t, strings.Repeat("e", 40), a.Excluded[0].Blob)
	head := strings.Repeat("a", 40)
	subjects := a.Subjects()
	require.Len(t, subjects, 1)
	assert.Equal(t, head, subjects[TypeV03+"/commithash:"+head][cryptoutil.DigestValue{Hash: crypto.SHA1}],
		"the commit subject carries the type it is signed under")

	// The exported predicate carries the list as the runner wrote it.
	out, err := json.Marshal(a)
	require.NoError(t, err)
	var pred map[string]any
	require.NoError(t, json.Unmarshal(out, &pred))
	require.Len(t, pred["excluded"], 2)
}

// v0.3 is the newest type present: a result with v0.2's fields and an
// excluded list is v0.3, and still needs both switches.
func TestV03CarriesV02Fields(t *testing.T) {
	raw := result(v02(v03(nil)))
	assert.ErrorContains(t, New(WithV03()).Load(raw), "v0.2 is not enabled")
	a := New(WithV02(), WithV03())
	require.NoError(t, a.Load(raw))
	assert.Equal(t, TypeV03, a.Type())
	assert.Len(t, a.Authors, 2)
}

func TestV03WithoutExcludedStaysOlder(t *testing.T) {
	a := New(WithV03())
	require.NoError(t, a.Load(result(nil)))
	assert.Equal(t, Type, a.Type(), "the switch alone changes nothing: no list, no v0.3")
	assert.Nil(t, a.Excluded)
}

func TestV03RefusesMalformedExcluded(t *testing.T) {
	entry := func(p, blob string) map[string]any { return map[string]any{"path": p, "blob": blob} }
	blob := strings.Repeat("e", 40)
	cases := []struct {
		name string
		val  any
		want string
	}{
		{"null", nil, "excluded is null"},
		{"empty", []any{}, "excluded is empty"},
		{"absolute path", []any{entry("/etc/passwd", blob)}, "not a clean path"},
		{"parent element", []any{entry("../outside", blob)}, "not a clean path"},
		{"unclean", []any{entry("a//b", blob)}, "not a clean path"},
		{"dot element", []any{entry("a/./b", blob)}, "not a clean path"},
		{"current dir", []any{entry(".", blob)}, "not a clean path"},
		{"empty path", []any{entry("", blob)}, "not a clean path"},
		{"newline", []any{entry("a\nb", blob)}, "not a clean path"},
		{"duplicate", []any{entry("a", blob), entry("a", blob)}, "listed twice"},
		{"short blob", []any{entry("a", "abc")}, "40-hex object id"},
		{"upper blob", []any{entry("a", strings.Repeat("E", 40))}, "40-hex object id"},
		{"missing blob", []any{map[string]any{"path": "a"}}, "40-hex object id"},
		{"unknown member", []any{map[string]any{"path": "a", "blob": blob, "gate": "x"}}, "unknown field"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := New(WithV03()).Load(result(func(m map[string]any) { m["excluded"] = c.val }))
			assert.ErrorContains(t, err, c.want)
		})
	}
}

// A person approves the head they read; they never claim the runner's
// exclusions, so an approval with the field is refused like any worker field.
func TestV03PersonApprovalCannotCarryExcluded(t *testing.T) {
	err := New(WithV03()).Load(humanResult(func(m map[string]any) {
		m["excluded"] = []any{map[string]any{"path": "a", "blob": strings.Repeat("e", 40)}}
	}))
	assert.ErrorContains(t, err, `approval field "excluded"`)
}

// A verifier finds the v0.3 class by type and decodes it with this attestor.
func TestV03Decodes(t *testing.T) {
	factory, ok := attestation.FactoryByType(TypeV03)
	require.True(t, ok, "a v0.3 statement decodes with the code-review attestor")
	a := New(WithV03())
	require.NoError(t, a.Load(result(v03(nil))))
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	typed := factory()
	require.NoError(t, json.Unmarshal(raw, typed))
	assert.Len(t, typed.(*Attestor).Excluded, 2)
}
