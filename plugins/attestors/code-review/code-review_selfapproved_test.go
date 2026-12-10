// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package code_review

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// There is no self-approval claim: approval.selfApproved, true or false, is a field the attestor does not know and Load
// refuses it, so it can neither be signed nor silently dropped by serialization (judge-reviewed-push v12 derives the fact).
func TestLoadRefusesASelfApprovalMarkerWhateverItsValue(t *testing.T) {
	for _, v := range []bool{true, false} {
		a := New(WithV02(), WithV05())
		require.Error(t, a.Load(humanResult(func(m map[string]any) {
			m["approval"] = map[string]any{"kind": "review", "reason": "read the diff; the finding is a false positive", "selfApproved": v}
			m["authors"] = []any{map[string]any{"id": "colek42@gmail.com", "kind": "human", "source": "push-metadata"}}
		})), "selfApproved=%v", v)
	}
	a := New(WithV02(), WithV05())
	require.NoError(t, a.Load(humanResult(func(m map[string]any) {
		m["approval"] = map[string]any{"kind": "review", "reason": "read the diff; the finding is a false positive"}
		m["authors"] = []any{map[string]any{"id": "colek42@gmail.com", "kind": "human", "source": "push-metadata"}}
	})))
	assert.Equal(t, TypeV05, a.Type(), "an approval with authors is signed as v0.5, the type judge-reviewed-push v5 onward selects")
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "selfApproved")
}
