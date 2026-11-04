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

package designsignoff

// The shared case table (jade/cmd/testdata/design_signoff_answers_cases.json)
// runs against the attestor, which owns the document parse. These cases pin
// CheckAnswers on its own, given the ids.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Ids have no numeric bound, so ordering must not go through an int:
// strconv.Atoi saturates, and two ids past MaxInt64 would sort by input order.
func TestCheckAnswersOrdersIdsPastAnyIntegerWidth(t *testing.T) {
	ids := []string{"D-9", "D-10", "D-9223372036854775808", "D-9223372036854775809", "D-100000000000000000000000"}
	want := []string{"D-9", "D-10", "D-9223372036854775808", "D-9223372036854775809", "D-100000000000000000000000"}
	for _, order := range [][]int{{0, 1, 2, 3, 4}, {4, 3, 2, 1, 0}, {3, 2, 4, 0, 1}} {
		in := make([]Answer, 0, len(order))
		for _, i := range order {
			in = append(in, Answer{ids[i], ChoiceRecommended, ""})
		}
		got, err := CheckAnswers(ids, DecisionApprove, in)
		require.NoError(t, err)
		gotIDs := make([]string, 0, len(got))
		for _, a := range got {
			gotIDs = append(gotIDs, a.ID)
		}
		require.Equal(t, want, gotIDs, "input order %v", order)
	}
}

func TestCheckAnswers(t *testing.T) {
	ids := []string{"D-1", "D-3", "D-2"}
	all := []Answer{{"D-3", ChoiceOther, "Bump to v0.2."}, {"D-1", ChoiceRecommended, ""}, {"D-2", ChoiceDefer, "Later."}}
	got, err := CheckAnswers(ids, DecisionApprove, all)
	require.NoError(t, err)
	require.Equal(t, []string{"D-1", "D-2", "D-3"}, []string{got[0].ID, got[1].ID, got[2].ID}, "sorted by number")

	_, err = CheckAnswers(ids, DecisionApproveWithConditions, all[:2])
	requireCode(t, err, CodeAnswersMissing)
	got, err = CheckAnswers(ids, DecisionReject, nil)
	require.NoError(t, err, "reject answers any subset")
	require.NotNil(t, got, "answers sign as [], never null")

	for name, c := range map[string]struct {
		a    Answer
		code string
	}{
		"undeclared id":   {Answer{"D-7", ChoiceRecommended, ""}, CodeUnknownAnswerID},
		"ordinal id":      {Answer{"3", ChoiceRecommended, ""}, CodeUnknownAnswerID},
		"bad choice":      {Answer{"D-1", "yes", ""}, CodeBadAnswer},
		"defer no note":   {Answer{"D-1", ChoiceDefer, ""}, CodeBadAnswer},
		"note over 1 KiB": {Answer{"D-1", ChoiceRecommended, strings.Repeat("x", MaxAnswerNote+1)}, CodeBadAnswer},
		"note not utf-8":  {Answer{"D-1", ChoiceOther, "caf\xe9"}, CodeBadAnswer},
	} {
		_, err := CheckAnswers(ids, DecisionReject, []Answer{c.a})
		requireCode(t, err, c.code, name)
	}
	_, err = CheckAnswers(ids, DecisionReject, []Answer{{"D-1", ChoiceRecommended, ""}, {"D-1", ChoiceDefer, "x"}})
	requireCode(t, err, CodeDuplicateAnswerID)

	var many []string
	var answers []Answer
	for i := 1; i <= MaxAnswers+1; i++ {
		many = append(many, fmt.Sprintf("D-%d", i))
		answers = append(answers, Answer{fmt.Sprintf("D-%d", i), ChoiceRecommended, ""})
	}
	_, err = CheckAnswers(many, DecisionApprove, answers)
	requireCode(t, err, CodeTooManyAnswers)
	_, err = CheckAnswers(many, DecisionReject, answers[:MaxAnswers])
	require.NoError(t, err)
}

func TestParseAnswers(t *testing.T) {
	got, err := ParseAnswers([]byte(`[{"id":"D-1","choice":"recommended","note":""}]`))
	require.NoError(t, err)
	require.Equal(t, []Answer{{"D-1", ChoiceRecommended, ""}}, got)
	for _, body := range []string{
		`null`, `{}`, `[{"id":"D-1","choice":"recommended"}]`,
		`[{"id":"D-1","choice":"recommended","note":"","x":1}]`,
		`[{"id":"D-1","choice":"recommended","note":""}] []`,
		"[{\"id\":\"D-1\",\"choice\":\"other\",\"note\":\"caf\xe9\"}]",
		// encoding/json decodes a lone surrogate escape to U+FFFD.
		`[{"id":"D-1","choice":"other","note":"\ud800"}]`,
		`[{"id":"D-1","choice":"other","note":"a\udfffb"}]`,
		`[{"id":"D-1","choice":"other","note":"\ufffd"}]`,
		`[{"id":"D-1\ud800","choice":"other","note":"n"}]`,
	} {
		_, err := ParseAnswers([]byte(body))
		requireCode(t, err, CodeBadAnswer, body)
	}
	got, err = LoadAnswers("")
	require.NoError(t, err)
	require.NotNil(t, got)
}
