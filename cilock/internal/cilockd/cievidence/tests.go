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
	"encoding/json"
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
	FailedTests []struct {
		Name      string `json:"name"`
		Suite     string `json:"suite"`
		Classname string `json:"classname"`
		Message   string `json:"message"`
	} `json:"failedTests"`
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
	out := TestResults{Failing: make([]cilockd.CIFailingTest, 0, min(len(p.FailedTests), maxFailedTests))}
	for _, f := range p.FailedTests {
		if len(out.Failing) == maxFailedTests {
			break
		}
		pkg := f.Suite
		if pkg == "" {
			pkg = f.Classname
		}
		out.Failing = append(out.Failing, cilockd.CIFailingTest{
			Name: clipField(f.Name), Package: clipField(pkg), Message: clipField(f.Message),
			Clipped: len(f.Name) > maxTestField || len(pkg) > maxTestField || len(f.Message) > maxTestField,
		})
	}
	switch {
	case p.Summary.Failed > 0 || p.Summary.Errors > 0 || len(p.FailedTests) > 0:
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
	var body testResultsBody
	if len(found) != 1 || json.Unmarshal(found[0], &body) != nil || body.Predicate == nil {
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
