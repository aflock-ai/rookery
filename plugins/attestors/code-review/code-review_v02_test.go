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
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// v0.2 (judge docs/design/planned/code-review-predicate-v02.md): a v0.1 result
// plus the change's author set and the reviewer's needs-human flag.
func v02(mut func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		m["authors"] = []any{
			map[string]any{"id": "spiffe://platform.example/agent/ace", "kind": "agent", "source": "requester"},
			map[string]any{"id": "spiffe://platform.example/agent/bolt", "kind": "agent", "source": "push", "commit": strings.Repeat("c", 40)},
		}
		m["needsHuman"] = map[string]any{"required": true, "reason": "touches the signing key rotation path"}
		if mut != nil {
			mut(m)
		}
	}
}

// v0.2 is off unless the runner turns it on: a v0.1 gate cannot see a v0.2
// statement, so nothing signs one by accident.
func TestV02IsOffByDefault(t *testing.T) {
	assert.ErrorContains(t, New().Load(result(v02(nil))), "v0.2 is not enabled")
	assert.ErrorContains(t, New().Load(humanResult(func(m map[string]any) {
		m["authors"] = []any{map[string]any{"id": "x", "kind": "agent", "source": "requester"}}
	})), "v0.2 is not enabled")
}

func TestV01ResultStaysV01(t *testing.T) {
	a := New()
	require.NoError(t, a.Load(result(nil)))
	assert.Equal(t, Type, a.Type(), "a result without the v0.2 fields is signed as v0.1, the type bound policies match")
	assert.Nil(t, a.Authors)
	assert.Nil(t, a.NeedsHuman)
}

func TestV02ResultIsSignedAsV02(t *testing.T) {
	a := New(WithV02())
	require.NoError(t, a.Load(result(v02(nil))))
	assert.Equal(t, TypeV02, a.Type())
	require.Len(t, a.Authors, 2)
	assert.Equal(t, "spiffe://platform.example/agent/bolt", a.Authors[1].ID)
	assert.Equal(t, strings.Repeat("c", 40), a.Authors[1].Commit)
	require.NotNil(t, a.NeedsHuman)
	assert.True(t, a.NeedsHuman.Required)
	head := strings.Repeat("a", 40)
	subjects := a.Subjects()
	require.Len(t, subjects, 1)
	assert.Equal(t, head, subjects[TypeV02+"/commithash:"+head][cryptoutil.DigestValue{Hash: crypto.SHA1}],
		"the commit subject carries the type it is signed under")
}

func TestV02NeedsHumanFalseCarriesNoReason(t *testing.T) {
	a := New(WithV02())
	require.NoError(t, a.Load(result(v02(func(m map[string]any) {
		m["needsHuman"] = map[string]any{"required": false, "reason": ""}
	}))))
	assert.False(t, a.NeedsHuman.Required)
}

func TestV02RefusesMalformedFields(t *testing.T) {
	for name, mut := range map[string]func(map[string]any){
		"authors without needsHuman": func(m map[string]any) { delete(m, "needsHuman") },
		"needsHuman without authors": func(m map[string]any) { delete(m, "authors") },
		"empty authors":              func(m map[string]any) { m["authors"] = []any{} },
		"author without id":          func(m map[string]any) { m["authors"] = []any{map[string]any{"kind": "agent", "source": "requester"}} },
		"author of another kind": func(m map[string]any) {
			m["authors"] = []any{map[string]any{"id": "x", "kind": "robot", "source": "push"}}
		},
		"author without source": func(m map[string]any) { m["authors"] = []any{map[string]any{"id": "x", "kind": "agent"}} },
		"author commit not a sha": func(m map[string]any) {
			m["authors"] = []any{map[string]any{"id": "x", "kind": "agent", "source": "push", "commit": "HEAD"}}
		},
		"author field unknown": func(m map[string]any) {
			m["authors"] = []any{map[string]any{"id": "x", "kind": "agent", "source": "push", "email": "x@y"}}
		},
		"needsHuman reason too short": func(m map[string]any) { m["needsHuman"] = map[string]any{"required": true, "reason": "risky"} },
		"needsHuman not an object":    func(m map[string]any) { m["needsHuman"] = true },
		"authors null":                func(m map[string]any) { m["authors"] = nil; delete(m, "needsHuman") },
		"needsHuman null":             func(m map[string]any) { m["needsHuman"] = nil; delete(m, "authors") },
		"needsHuman.required missing": func(m map[string]any) {
			m["needsHuman"] = map[string]any{"reason": "signing changes need a human review"}
		},
		"needsHuman.required null": func(m map[string]any) {
			m["needsHuman"] = map[string]any{"required": nil, "reason": "signing changes need a human review"}
		},
		"needsHuman.required a string": func(m map[string]any) {
			m["needsHuman"] = map[string]any{"required": "true", "reason": "signing changes need a human review"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, New(WithV02()).Load(result(v02(mut))))
		})
	}
}

// A person's approval may carry the author set (policy v4 refuses an approver
// in it); needs-human is a reviewer's flag, never a person's.
func TestV02PersonApproval(t *testing.T) {
	a := New(WithV02())
	require.NoError(t, a.Load(humanResult(func(m map[string]any) {
		m["authors"] = []any{map[string]any{"id": "spiffe://platform.example/agent/ace", "kind": "agent", "source": "requester"}}
	})))
	assert.Equal(t, TypeV02, a.Type())
	assert.Error(t, New(WithV02()).Load(humanResult(func(m map[string]any) { m["authors"] = nil })), "a null authors never selects v0.1")
	assert.Error(t, New(WithV02()).Load(humanResult(func(m map[string]any) {
		m["needsHuman"] = map[string]any{"required": true, "reason": "a person asks a person"}
	})))
}

// Both types decode with this attestor, so a verifier reads v0.1 and v0.2 envelopes alike.
func TestBothTypesDecode(t *testing.T) {
	for _, typ := range []string{Type, TypeV02} {
		f, ok := attestation.FactoryByType(typ)
		require.True(t, ok, typ)
		assert.Equal(t, Name, f().Name())
	}
}
