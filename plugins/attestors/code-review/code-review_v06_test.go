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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// v06Diff is the sha256 of the diff bytes a reviewer's prompt carried.
var v06Diff = sha256hex("diff --git a/a.go b/a.go\n")

// v0.6: a result plus the digest of the diff bytes the reviewer was shown
// (judge docs/design/planned/code-review-diff-digest.md).
func v06(mut func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		m["diffDigest"] = v06Diff
		if mut != nil {
			mut(m)
		}
	}
}

func TestV06IsOffByDefault(t *testing.T) {
	assert.ErrorContains(t, New().Load(result(v06(nil))), "v0.6 is not enabled")
	assert.ErrorContains(t, New(WithV02(), WithV03(), WithV04(), WithV05()).Load(result(v05(v06(nil)))), "v0.6 is not enabled",
		"an older switch does not admit a v0.6 field")
}

func TestV06ResultIsSignedAsV06(t *testing.T) {
	a := New(WithV06())
	require.NoError(t, a.Load(result(v06(nil))))
	assert.Equal(t, TypeV06, a.Type())
	assert.Equal(t, v06Diff, a.DiffDigest)
	head := strings.Repeat("a", 40)
	subjects := a.Subjects()
	require.Len(t, subjects, 1)
	assert.Equal(t, head, subjects[TypeV06+"/commithash:"+head][cryptoutil.DigestValue{Hash: crypto.SHA1}])
}

// The v0.6 copy is the v0.5 copy plus the digest: v0.6 wins over the v0.5
// switch, and its change subject is named under v0.6, so a v0.5 search by
// change never returns it.
func TestV06CarriesV05AndTypesItsChangeSubject(t *testing.T) {
	a := New(WithV02(), WithV05(), WithV06())
	require.NoError(t, a.Load(result(v02(v05(v06(nil))))))
	assert.Equal(t, TypeV06, a.Type())
	subjects := a.Subjects()
	require.Len(t, subjects, 2)
	sum := sha256.Sum256([]byte("testifysec/judge/" + v05Change))
	assert.Equal(t, hex.EncodeToString(sum[:]), subjects[TypeV06+"/changeid:testifysec/judge/"+v05Change][cryptoutil.DigestValue{Hash: crypto.SHA256}])
	_, v05Subject := subjects[ChangeSubject("testifysec/judge", v05Change)]
	assert.False(t, v05Subject)
	assert.ErrorContains(t, New(WithV06()).Load(result(v05(v06(nil)))), "v0.5 is not enabled",
		"every older field still needs its own switch")
}

// Under v0.6 a result without the digest keeps its older type: a gate bound to
// v0.6 reads only reviews that name the bytes they read.
func TestV06SwitchAloneChangesNoOlderType(t *testing.T) {
	a := New(WithV05(), WithV06())
	require.NoError(t, a.Load(result(nil)))
	assert.Equal(t, TypeV05, a.Type())
	b := New(WithV06())
	require.NoError(t, b.Load(result(nil)))
	assert.Equal(t, Type, b.Type())
}

func TestV06RefusesMalformed(t *testing.T) {
	for name, v := range map[string]any{
		"empty":     "",
		"null":      nil,
		"short":     strings.Repeat("a", 63),
		"long":      strings.Repeat("a", 65),
		"uppercase": strings.ToUpper(v06Diff),
		"prefixed":  "sha256:" + v06Diff,
		"number":    7,
	} {
		t.Run(name, func(t *testing.T) {
			err := New(WithV06()).Load(result(func(m map[string]any) { m["diffDigest"] = v }))
			assert.Error(t, err)
		})
	}
}

// encoding/json matches keys case-insensitively, so a differently cased key
// still fills DiffDigest and selects v0.6: it gets the same switch and format
// checks as the canonical one.
func TestV06CaseVariantKeyIsChecked(t *testing.T) {
	for _, k := range []string{"DiffDigest", "DIFFDIGEST", "diffdigest"} {
		assert.ErrorContains(t, New().Load(result(func(m map[string]any) { m[k] = v06Diff })), "v0.6 is not enabled", k)
		assert.ErrorContains(t, New(WithV06()).Load(result(func(m map[string]any) { m[k] = "nope" })), "sha256 hex", k)
	}
}

// A carry signs the interdiff it read, never a diffDigest.
func TestV06RefusesCarry(t *testing.T) {
	assert.ErrorContains(t, New(WithV03(), WithV06()).Load(result(carry(v06(nil)))), "not for scope carry")
}

// A person's approval names no prompt, so it carries no diffDigest.
func TestV06PersonApprovalCarriesNone(t *testing.T) {
	err := New(WithV06()).Load(humanResult(func(m map[string]any) { m["diffDigest"] = v06Diff }))
	assert.ErrorContains(t, err, `approval field "diffDigest"`)
}

func TestV06Decodes(t *testing.T) {
	factory, ok := attestation.FactoryByType(TypeV06)
	require.True(t, ok, "a v0.6 statement decodes with the code-review attestor")
	a := New(WithV06())
	require.NoError(t, a.Load(result(v06(nil))))
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	typed := factory()
	require.NoError(t, json.Unmarshal(raw, typed))
	assert.Equal(t, v06Diff, typed.(*Attestor).DiffDigest)
}

func TestV06SchemaNamesDiffDigest(t *testing.T) {
	raw, err := json.Marshal(New().Schema())
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"diffDigest"`)
}
