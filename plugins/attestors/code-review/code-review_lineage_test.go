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
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const lineageChange = "9f3c2a7e-1b4d-4c8a-9e2f-0a1b2c3d4e5f"

// withLineage: a worker result plus the requester's lineage claim
// (judge docs/design/planned/change-lineage.md, decision 4).
func withLineage(l map[string]any) func(map[string]any) {
	return func(m map[string]any) { m["lineage"] = l }
}

func fullLineage() map[string]any {
	return map[string]any{
		"branch":     "feat/review-lineage",
		"changeId":   lineageChange,
		"prevHead":   strings.Repeat("b", 40),
		"prevReview": strings.Repeat("c", 64),
	}
}

func TestLineageNeedsV03(t *testing.T) {
	assert.ErrorContains(t, New().Load(result(withLineage(fullLineage()))), "v0.3 is not enabled")
}

func TestLineageResultIsSignedAsV03(t *testing.T) {
	a := New(WithV03())
	require.NoError(t, a.Load(result(withLineage(fullLineage()))))
	assert.Equal(t, TypeV03, a.Type(), "lineage alone selects v0.3, no excluded list needed")
	require.NotNil(t, a.Lineage)
	assert.Equal(t, Lineage{Branch: "feat/review-lineage", ChangeID: lineageChange,
		PrevHead: strings.Repeat("b", 40), PrevReview: strings.Repeat("c", 64)}, *a.Lineage)
	out, err := json.Marshal(a)
	require.NoError(t, err)
	var pred map[string]any
	require.NoError(t, json.Unmarshal(out, &pred))
	assert.Equal(t, lineageChange, pred["lineage"].(map[string]any)["changeId"])
}

func TestLineageMembersAreOptionalButNotAllAbsent(t *testing.T) {
	require.NoError(t, New(WithV03()).Load(result(withLineage(map[string]any{"branch": "feat/x"}))))
	// Any name git allows as a branch, an apostrophe included.
	require.NoError(t, New(WithV03()).Load(result(withLineage(map[string]any{"branch": "feat/it's-é"}))))
	assert.ErrorContains(t, New(WithV03()).Load(result(withLineage(map[string]any{}))), "lineage is empty")
	assert.ErrorContains(t, New(WithV03()).Load(result(func(m map[string]any) { m["lineage"] = nil })), "lineage is null")
}

// The worker only shape-checks what the requester claims; a malformed claim
// is refused, never signed.
func TestLineageShape(t *testing.T) {
	bad := map[string]map[string]any{
		"changeId not a v4 uuid":  {"changeId": "not-a-uuid"},
		"changeId uppercase":      {"changeId": strings.ToUpper(lineageChange)},
		"prevHead not 40-hex":     {"prevHead": "abc"},
		"prevReview not 64-hex":   {"prevReview": strings.Repeat("c", 40)},
		"branch with a control":   {"branch": "feat/\nx"},
		"branch too long":         {"branch": strings.Repeat("b", 256)},
		"branch with a space":     {"branch": "feat x"},
		"branch with a colon":     {"branch": "feat:x"},
		"unknown member":          {"branch": "feat/x", "pr": 12},
		"prevReview without head": {"prevReview": strings.Repeat("c", 64)},
	}
	for name, l := range bad {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, New(WithV03()).Load(result(withLineage(l))))
		})
	}
}

// A person's approval never carries lineage: it is the worker's record of a
// round, not a person's claim.
func TestApprovalRefusesLineage(t *testing.T) {
	raw := `{"head":"` + strings.Repeat("a", 40) + `","verdict":"APPROVED","severity":"none","scope":"full",` +
		`"approval":{"kind":"review","reason":"read it"},"finishedAt":1,"lineage":{"branch":"feat/x"}}`
	assert.Error(t, New(WithV03()).Load([]byte(raw)))
}
