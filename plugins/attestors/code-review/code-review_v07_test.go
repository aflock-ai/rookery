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

// v0.7: a v0.6 result plus the branch the signer verified the review's base
// and configuration on, in the repository it names (judge
// docs/design/planned/code-review-target-ref.md).
func v07(mut func(map[string]any)) func(map[string]any) {
	return v06(func(m map[string]any) {
		m["targetRef"] = "refs/heads/main"
		m["repository"] = "testifysec/judge"
		if mut != nil {
			mut(m)
		}
	})
}

func TestV07IsOffByDefault(t *testing.T) {
	assert.ErrorContains(t, New(WithV05(), WithV06()).Load(result(v07(nil))), "v0.7 is not enabled",
		"an older switch does not admit a v0.7 field")
}

// A review that names its target but no change carries repository alone: the
// branch is a branch of that repository.
func TestV07WithoutAChangeIsSignedAsV07(t *testing.T) {
	a := New(WithV05(), WithV06(), WithV07())
	require.NoError(t, a.Load(result(v07(nil))))
	assert.Equal(t, TypeV07, a.Type())
	assert.Equal(t, "refs/heads/main", a.TargetRef)
	assert.Equal(t, "testifysec/judge", a.Repository)
	head := strings.Repeat("a", 40)
	subjects := a.Subjects()
	require.Len(t, subjects, 1, "no change, so no change subject")
	assert.Equal(t, head, subjects[TypeV07+"/commithash:"+head][cryptoutil.DigestValue{Hash: crypto.SHA1}])
}

// The v0.7 copy is the v0.6 copy plus the target: its change subject is named
// under v0.7, so neither a v0.5 nor a v0.6 search by change returns it.
func TestV07CarriesV05AndTypesItsChangeSubject(t *testing.T) {
	a := New(WithV02(), WithV05(), WithV06(), WithV07())
	require.NoError(t, a.Load(result(v02(v05(v07(nil))))))
	assert.Equal(t, TypeV07, a.Type())
	subjects := a.Subjects()
	require.Len(t, subjects, 2)
	_, ok := subjects[TypeV07+"/changeid:testifysec/judge/"+v05Change]
	assert.True(t, ok)
	assert.ErrorContains(t, New(WithV07()).Load(result(v07(nil))), "v0.5 is not enabled",
		"repository is a v0.5 field and needs its own switch")
	assert.ErrorContains(t, New(WithV05(), WithV07()).Load(result(v07(nil))), "v0.6 is not enabled",
		"diffDigest is a v0.6 field and needs its own switch")
}

// A target is a branch of a named repository, over the bytes the reviewer
// was shown: without repository or diffDigest it is refused, and repository
// alone (no change, no target) stays refused as in v0.5.
func TestV07NeedsRepositoryAndDiffDigest(t *testing.T) {
	all := New(WithV05(), WithV06(), WithV07())
	assert.ErrorContains(t, all.Load(result(v07(func(m map[string]any) { delete(m, "repository") }))), "targetRef needs repository")
	assert.ErrorContains(t, New(WithV05(), WithV06(), WithV07()).Load(result(v07(func(m map[string]any) { delete(m, "diffDigest") }))), "targetRef needs diffDigest")
	assert.ErrorContains(t, New(WithV05(), WithV06(), WithV07()).Load(result(func(m map[string]any) { m["repository"] = "testifysec/judge" })), "come together")
}

func TestV07RefusesMalformed(t *testing.T) {
	for name, v := range map[string]any{
		"empty":        "",
		"null":         nil,
		"bare branch":  "main",
		"a tag":        "refs/tags/v1",
		"no branch":    "refs/heads/",
		"dot dot":      "refs/heads/a..b",
		"space":        "refs/heads/a b",
		"trailing /":   "refs/heads/main/",
		"double slash": "refs/heads/a//b",
		"lock":         "refs/heads/main.lock",
		"leading dot":  "refs/heads/.main",
		"trailing dot": "refs/heads/release.",
		"reflog":       "refs/heads/release@{1}",
		"number":       7,
	} {
		t.Run(name, func(t *testing.T) {
			err := New(WithV05(), WithV06(), WithV07()).Load(result(v07(func(m map[string]any) { m["targetRef"] = v })))
			assert.Error(t, err)
		})
	}
}

// encoding/json matches keys case-insensitively: a differently cased key still
// fills TargetRef, so it gets the same switch and format checks.
func TestV07CaseVariantKeyIsChecked(t *testing.T) {
	for _, k := range []string{"TargetRef", "TARGETREF", "targetref"} {
		mut := func(v string) func(map[string]any) {
			return v06(func(m map[string]any) { m["repository"] = "testifysec/judge"; m[k] = v })
		}
		assert.ErrorContains(t, New(WithV05(), WithV06()).Load(result(mut("refs/heads/main"))), "v0.7 is not enabled", k)
		assert.ErrorContains(t, New(WithV05(), WithV06(), WithV07()).Load(result(mut("main"))), "refs/heads/", k)
		assert.Error(t, New(WithV05(), WithV06()).Load(result(mut(""))), "an empty %s is refused, not ignored", k)
	}
}

// A carry is v0.3 only, and a person's approval names no configuration the
// signer could verify a branch from.
func TestV07RefusesCarryAndPersonApproval(t *testing.T) {
	err := New(WithV03(), WithV05(), WithV06(), WithV07()).Load(result(carry(func(m map[string]any) {
		m["targetRef"], m["repository"] = "refs/heads/main", "testifysec/judge"
	})))
	assert.Error(t, err)
	err = New(WithV07()).Load(humanResult(func(m map[string]any) { m["targetRef"] = "refs/heads/main" }))
	assert.ErrorContains(t, err, `approval field "targetRef"`)
}

func TestV07Decodes(t *testing.T) {
	factory, ok := attestation.FactoryByType(TypeV07)
	require.True(t, ok, "a v0.7 statement decodes with the code-review attestor")
	a := New(WithV05(), WithV06(), WithV07())
	require.NoError(t, a.Load(result(v07(nil))))
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	typed := factory()
	require.NoError(t, json.Unmarshal(raw, typed))
	assert.Equal(t, "refs/heads/main", typed.(*Attestor).TargetRef)
}

func TestV07SchemaNamesTargetRef(t *testing.T) {
	raw, err := json.Marshal(New().Schema())
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"targetRef"`)
}
