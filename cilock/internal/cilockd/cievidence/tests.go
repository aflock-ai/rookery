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

package cievidence

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// testResultsType is the test-results attestor's published type
// (plugins/attestors/test-results Type).
const testResultsType = "https://aflock.ai/attestations/test-results/v0.1"

const (
	// maxFailedTests bounds the failed tests read from one collection, and
	// maxTestField the bytes kept of each of a test's name, package and message.
	maxFailedTests   = 100
	maxTestField     = 4096
	testsNotReported = "not-reported"
	jsonNull         = "null"
)

// TestResults is what a collection's test-results attestation records.
type TestResults struct {
	Status  string // passed, failed or not-reported
	Failing []cilockd.CIFailingTest
}

// testResultsBody is the part of the attestation read here. The attestor
// signs its fields under a "predicate" key (testresults.Attestor), so a body
// with the summary at the top level is not its shape and is not read.
type testResultsBody struct {
	Predicate *testResultsPredicate `json:"predicate"`
}

type testResultsPredicate struct {
	Summary struct {
		Total  int `json:"total"`
		Passed int `json:"passed"`
		Failed int `json:"failed"`
		Errors int `json:"errors"`
	} `json:"summary"`
	FailedTests failedTests `json:"failedTests"`
}

// failedTests is the attestor's failedTests list read as a stream: the first
// maxFailedTests entries are kept with each field clipped, and every later one
// is checked for the same shape and counted without holding its text, so the
// memory a long list costs is the kept entries plus one entry at a time.
type failedTests struct {
	kept   []failedTest
	listed int
}

type failedTest struct {
	Name      testField `json:"name"`
	Suite     testField `json:"suite"`
	Classname testField `json:"classname"`
	Message   testField `json:"message"`
}

// failedTestShape checks an entry past the kept ones: the same fields, read
// as strings, none of them held.
type failedTestShape struct {
	Name      stringShape `json:"name"`
	Suite     stringShape `json:"suite"`
	Classname stringShape `json:"classname"`
	Message   stringShape `json:"message"`
}

// UnmarshalJSON reads the list as encoding/json reads a slice: null leaves
// none, a second failedTests key replaces the first, and an entry that is not
// an object of string fields refuses the whole body.
func (l *failedTests) UnmarshalJSON(b []byte) error {
	*l = failedTests{}
	if string(b) == jsonNull {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return &json.UnmarshalTypeError{Value: "non-array", Type: reflect.TypeFor[[]failedTest]()}
	}
	for dec.More() {
		if l.listed < maxFailedTests {
			var f failedTest
			if err := dec.Decode(&f); err != nil {
				return err
			}
			l.kept = append(l.kept, f)
		} else if err := dec.Decode(&failedTestShape{}); err != nil {
			return err
		}
		l.listed++
	}
	_, err := dec.Token()
	return err
}

// testField is one string field of a kept failed test, clipped to
// maxTestField bytes as it is read.
type testField struct {
	s       string
	clipped bool
}

func (f *testField) UnmarshalJSON(b []byte) error {
	if string(b) == jsonNull {
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*f = testField{s: clipField(s), clipped: len(s) > maxTestField}
	return nil
}

// stringShape accepts what a string field accepts, a string or null, and
// keeps nothing.
type stringShape struct{}

func (stringShape) UnmarshalJSON(b []byte) error {
	if string(b) == jsonNull || (len(b) > 0 && b[0] == '"') {
		return nil
	}
	return &json.UnmarshalTypeError{Value: "non-string", Type: reflect.TypeFor[string]()}
}

// CollectionTestResults reads the test-results attestation of a collection
// Verify already admitted; nothing about it is judged here beyond its shape.
// Exactly one attestation of the exact type is read; none, a second, or
// another version (any type naming test-results) is not-reported, never a
// guess. A run failed when the summary counts a failure or an error or a
// failed test is listed, passed when some passed and none failed, and is
// not-reported when none ran (zero tests, or every test skipped, is not a pass).
func CollectionTestResults(raw []byte) TestResults {
	p, ok := onlyTestResults(raw)
	if !ok {
		return TestResults{Status: testsNotReported}
	}
	out := TestResults{Failing: make([]cilockd.CIFailingTest, 0, len(p.FailedTests.kept))}
	for _, f := range p.FailedTests.kept {
		pkg := f.Suite
		if pkg.s == "" {
			pkg = f.Classname
		}
		out.Failing = append(out.Failing, cilockd.CIFailingTest{
			Name: f.Name.s, Package: pkg.s, Message: f.Message.s,
			Clipped: f.Name.clipped || pkg.clipped || f.Message.clipped,
		})
	}
	switch {
	case p.Summary.Failed > 0 || p.Summary.Errors > 0 || p.FailedTests.listed > 0:
		out.Status = "failed"
	case p.Summary.Total > 0 && p.Summary.Passed > 0:
		out.Status = "passed"
	default:
		out.Status = testsNotReported
	}
	return out
}

// onlyTestResults is the predicate of the collection's one test-results
// attestation of the exact type, or false for none, a second, a look-alike,
// or a body not in the attestor's shape.
func onlyTestResults(raw []byte) (*testResultsPredicate, bool) {
	var env dsse.Envelope
	if json.Unmarshal(raw, &env) != nil {
		return nil, false
	}
	st, ok := parseStatement(env.Payload)
	if !ok {
		return nil, false
	}
	var found []json.RawMessage
	for _, a := range st.Predicate.Attestations {
		switch {
		case a.Type == testResultsType:
			found = append(found, a.Attestation)
		case strings.Contains(strings.ToLower(a.Type), "test-results"):
			return nil, false
		}
	}
	if len(found) != 1 {
		return nil, false
	}
	return testResultsIn(found[0])
}

// testResultsIn is the predicate of one test-results attestation body, or
// false for a body not in the attestor's shape.
func testResultsIn(raw []byte) (*testResultsPredicate, bool) {
	var body testResultsBody
	if json.Unmarshal(raw, &body) != nil || body.Predicate == nil {
		return nil, false
	}
	return body.Predicate, true
}

// clipField keeps at most maxTestField bytes of s, cut on a rune boundary.
func clipField(s string) string {
	if len(s) <= maxTestField {
		return s
	}
	return strings.Clone(strings.ToValidUTF8(s[:maxTestField], "")) // a copy: the clip does not keep the whole field alive
}
