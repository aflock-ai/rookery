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

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	ds "github.com/aflock-ai/rookery/attestation/designsignoff"
)

// answersTable is this module's copy of the one case table for DecisionIDs
// and CheckAnswers, so the test runs when rookery is built on its own.
// jadeAnswersTable is the table jade's copy of the two runs
// (jade/cmd/design_signoff_answers.go); TestAnswersTableIsJadesTable holds
// the copies byte-equal, so the two parsers cannot drift.
const (
	answersTable     = "testdata/answers_cases.json"
	jadeAnswersTable = "../../../../../jade/cmd/testdata/design_signoff_answers_cases.json"
)

func TestAnswersTableIsJadesTable(t *testing.T) {
	theirs, err := os.ReadFile(jadeAnswersTable)
	if err != nil {
		if os.Getenv("JADE_FORMAL_DIFFERENTIAL") == "1" {
			t.Fatalf("jade's answers table is unreadable: %v", err)
		}
		t.Skipf("jade's answers table not on disk (%v), as when rookery is built on its own; set JADE_FORMAL_DIFFERENTIAL=1 to make this fatal", err)
	}
	ours, err := os.ReadFile(answersTable)
	require.NoError(t, err)
	require.True(t, bytes.Equal(ours, theirs), "%s differs from %s: copy jade's table here (cp %s %s)", answersTable, jadeAnswersTable, jadeAnswersTable, answersTable)
}

func TestSharedAnswersTable(t *testing.T) {
	raw, err := os.ReadFile(answersTable)
	require.NoError(t, err)
	var table struct {
		Comment     string `json:"comment"`
		DecisionIDs []struct {
			Name    string   `json:"name"`
			Content string   `json:"content"`
			IDs     []string `json:"ids"`
			Code    string   `json:"code"`
		} `json:"decisionIDs"`
		CheckAnswers []struct {
			Name     string      `json:"name"`
			Content  string      `json:"content"`
			Decision string      `json:"decision"`
			Answers  []ds.Answer `json:"answers"`
			Sorted   []string    `json:"sorted"`
			Code     string      `json:"code"`
		} `json:"checkAnswers"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.DecisionIDs)
	require.NotEmpty(t, table.CheckAnswers)

	for _, c := range table.DecisionIDs {
		t.Run("ids/"+c.Name, func(t *testing.T) {
			ids, err := DecisionIDs(c.Content)
			if c.Code != "" {
				requireCode(t, err, c.Code)
				return
			}
			require.NoError(t, err)
			if len(c.IDs) == 0 {
				require.Empty(t, ids)
				return
			}
			require.Equal(t, c.IDs, ids)
		})
	}
	for _, c := range table.CheckAnswers {
		t.Run("answers/"+c.Name, func(t *testing.T) {
			var got []ds.Answer
			declared, err := DecisionIDs(c.Content)
			if err == nil {
				got, err = ds.CheckAnswers(declared, c.Decision, c.Answers)
			}
			if c.Code != "" {
				requireCode(t, err, c.Code)
				return
			}
			require.NoError(t, err)
			ids := []string{}
			for _, a := range got {
				ids = append(ids, a.ID)
			}
			require.Equal(t, c.Sorted, ids)
		})
	}
}
