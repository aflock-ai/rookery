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
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Answers to a document's open decisions, signed beside the decision
// (docs/design/planned/signing-intent-at-step-up.md section 2). The question
// text is not copied in: content is embedded, so a reader re-parses it and
// pairs each answer with its decision. The parse itself (which D-<n> ids a
// document declares) walks a markdown AST and lives with the attestor
// (plugins/attestors/design-signoff/decisions.go), so this module, which
// every rookery module requires, does not take a markdown parser.

const (
	ChoiceRecommended = "recommended"
	ChoiceOther       = "other"
	ChoiceDefer       = "defer"

	MaxAnswers    = 64
	MaxAnswerNote = 1 << 10

	CodeDecisionsAmbiguous  = "decisionsAmbiguous"  // DSO-28a
	CodeDecisionsUnmarked   = "decisionsUnmarked"   // DSO-28b
	CodeDuplicateDecisionID = "duplicateDecisionId" // DSO-28c
	CodeUnknownAnswerID     = "unknownAnswerId"     // DSO-24
	CodeDuplicateAnswerID   = "duplicateAnswerId"   // DSO-25
	CodeAnswersMissing      = "answersMissing"      // DSO-26
	CodeBadAnswer           = "badAnswer"           // DSO-27
	CodeTooManyAnswers      = "tooManyAnswers"
)

// Answer is the signer's answer to one decision the document marks D-<n>.
type Answer struct {
	ID     string `json:"id" jsonschema:"pattern=^D-[1-9][0-9]*$"`
	Choice string `json:"choice" jsonschema:"enum=recommended,enum=other,enum=defer"`
	Note   string `json:"note"`
}

var answerID = regexp.MustCompile(`^D-([1-9][0-9]*)$`)

// ParseAnswers decodes an answers file strictly, like a conditions file: a
// JSON array of objects with exactly id, choice and note, nothing after it.
func ParseAnswers(data []byte) ([]Answer, error) {
	if !utf8.Valid(data) {
		return nil, Refuse(CodeBadAnswer, "answers file is not valid UTF-8")
	}
	var raw []struct {
		ID     *string `json:"id"`
		Choice *string `json:"choice"`
		Note   *string `json:"note"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, Refuse(CodeBadAnswer, "answers file is not a JSON array of {id, choice, note}: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, Refuse(CodeBadAnswer, "answers file has data after the array")
	}
	if raw == nil {
		return nil, Refuse(CodeBadAnswer, "answers file must hold an array, not null")
	}
	out := make([]Answer, 0, len(raw))
	for i, a := range raw {
		if a.ID == nil || a.Choice == nil || a.Note == nil {
			return nil, Refuse(CodeBadAnswer, "answer %d must set id, choice and note", i)
		}
		if strings.ContainsRune(*a.ID, utf8.RuneError) || strings.ContainsRune(*a.Choice, utf8.RuneError) || strings.ContainsRune(*a.Note, utf8.RuneError) {
			// As in ParseConditions: a lone surrogate escape decodes to U+FFFD.
			return nil, Refuse(CodeBadAnswer, "answer %d holds U+FFFD or a lone surrogate escape, which JSON decoding cannot carry exactly", i)
		}
		out = append(out, Answer{ID: *a.ID, Choice: *a.Choice, Note: *a.Note})
	}
	return out, nil
}

// LoadAnswers reads an answers file ("" means none given).
func LoadAnswers(file string) ([]Answer, error) {
	if file == "" {
		return []Answer{}, nil
	}
	data, err := readBounded(file, maxConditionsFile)
	if err != nil {
		return nil, Refuse(CodeBadAnswer, "%v", err)
	}
	return ParseAnswers(data)
}

// CheckAnswers holds answers to the decisions a document declares (ids, in
// document order) and returns them sorted by the number in their id, so one
// set of answers has one encoding. approve and approve-with-conditions must
// answer every decision (defer is how a signer approves without deciding);
// reject may answer any subset. An unknown or repeated id, a bad choice, a
// missing or long note, or more than MaxAnswers is refused.
func CheckAnswers(ids []string, decision string, answers []Answer) ([]Answer, error) {
	declared := map[string]bool{}
	for _, id := range ids {
		declared[id] = true
	}
	if len(answers) > MaxAnswers {
		return nil, Refuse(CodeTooManyAnswers, "%d answers exceed the limit of %d", len(answers), MaxAnswers)
	}
	seen := map[string]bool{}
	for _, a := range answers {
		if err := checkAnswer(a, declared, seen); err != nil {
			return nil, err
		}
		seen[a.ID] = true
	}
	if decision != DecisionReject {
		for _, id := range ids {
			if !seen[id] {
				return nil, Refuse(CodeAnswersMissing, "decision %s is unanswered; %s answers every decision (defer to approve without deciding)", id, decision)
			}
		}
	}
	out := append([]Answer{}, answers...)
	sort.Slice(out, func(i, j int) bool { return idLess(out[i].ID, out[j].ID) })
	return out, nil
}

// checkAnswer refuses one answer: an id the document does not declare or
// that is already answered, a bad choice, or a bad note.
func checkAnswer(a Answer, declared, seen map[string]bool) error {
	switch {
	case !answerID.MatchString(a.ID) || !declared[a.ID]:
		return Refuse(CodeUnknownAnswerID, "answer %q names no decision the document declares", a.ID)
	case seen[a.ID]:
		return Refuse(CodeDuplicateAnswerID, "decision %s is answered twice", a.ID)
	case a.Choice != ChoiceRecommended && a.Choice != ChoiceOther && a.Choice != ChoiceDefer:
		return Refuse(CodeBadAnswer, "answer %s choice %q is not recommended, other or defer", a.ID, a.Choice)
	case a.Choice != ChoiceRecommended && strings.TrimSpace(a.Note) == "":
		return Refuse(CodeBadAnswer, "answer %s is %s, so its note must say what instead or why", a.ID, a.Choice)
	case len(a.Note) > MaxAnswerNote || !utf8.ValidString(a.Note):
		return Refuse(CodeBadAnswer, "answer %s note is over %d bytes or not UTF-8", a.ID, MaxAnswerNote)
	}
	return nil
}

// idLess orders two ids accepted by answerID by their number, without
// converting it: the ids have no bound, and strconv.Atoi saturates, which
// would let two large ids sort by input order. With no leading zeros, a
// shorter decimal is smaller and equal lengths compare as strings.
func idLess(a, b string) bool {
	x, y := strings.TrimPrefix(a, "D-"), strings.TrimPrefix(b, "D-")
	if len(x) != len(y) {
		return len(x) < len(y)
	}
	return x < y
}
