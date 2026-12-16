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

package cievidence

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/environment"
	"github.com/aflock-ai/rookery/plugins/attestors/git"
	testresults "github.com/aflock-ai/rookery/plugins/attestors/test-results"
	"github.com/stretchr/testify/require"
)

// The types this package reads are the attestors' own published types: a typo
// here would refuse every genuine collection while fixtures built from the same
// constants stayed green.
func TestTypesAreTheAttestorsOwn(t *testing.T) {
	require.Equal(t, commandrun.V02PredicateType, commandRunType)
	require.Equal(t, git.Type, gitType)
	require.Equal(t, environment.Type, environmentType)
	require.Equal(t, testresults.Type, testResultsType)
}

// envelopeWith wraps attestations, each {type, body}, in an unsigned envelope:
// CollectionTestResults judges shape only and is called on a collection
// Verify already admitted.
func envelopeWith(t *testing.T, atts ...[2]any) []byte {
	t.Helper()
	parts := make([]string, 0, len(atts))
	for _, a := range atts {
		b, err := json.Marshal(a[1])
		require.NoError(t, err)
		parts = append(parts, `{"type":"`+a[0].(string)+`","attestation":`+string(b)+`}`)
	}
	payload := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"` + collType + `","predicate":{"name":"unit","attestations":[` + strings.Join(parts, ",") + `]}}`
	raw, err := json.Marshal(dsse.Envelope{PayloadType: "application/vnd.in-toto+json", Payload: []byte(payload)})
	require.NoError(t, err)
	return raw
}

// report is what the real test-results attestor signs, marshaled by its own type.
func report(total, passed, failed, errs int, failing ...testresults.FailedTest) testresults.Attestor {
	return testresults.Attestor{Predicate: testresults.Predicate{Format: "junit",
		Summary:     testresults.Summary{Total: total, Passed: passed, Failed: failed, Errors: errs},
		FailedTests: failing}}
}

func TestCollectionTestResultsReadsTheAttestorsShape(t *testing.T) {
	tr := testresults.Type
	for name, tc := range map[string]struct {
		raw    []byte
		status string
		names  []string
	}{
		"passed":             {envelopeWith(t, [2]any{tr, report(3, 3, 0, 0)}), "passed", nil},
		"failed":             {envelopeWith(t, [2]any{tr, report(3, 2, 1, 0, testresults.FailedTest{Name: "TestA", Suite: "pkg/a", Message: "boom"})}), "failed", []string{"TestA"}},
		"an error counts":    {envelopeWith(t, [2]any{tr, report(3, 3, 0, 1)}), "failed", nil},
		"a listed failure":   {envelopeWith(t, [2]any{tr, report(3, 3, 0, 0, testresults.FailedTest{Name: "TestB", Classname: "c.B"})}), "failed", []string{"TestB"}},
		"all skipped":        {envelopeWith(t, [2]any{tr, report(4, 0, 0, 0)}), "not-reported", nil},
		"no tests":           {envelopeWith(t, [2]any{tr, report(0, 0, 0, 0)}), "not-reported", nil},
		"no attestation":     {envelopeWith(t), "not-reported", nil},
		"two attestations":   {envelopeWith(t, [2]any{tr, report(1, 1, 0, 0)}, [2]any{tr, report(1, 0, 1, 0)}), "not-reported", nil},
		"a look-alike alone": {envelopeWith(t, [2]any{"https://evil.example/attestations/test-results/v0.1", report(1, 1, 0, 0)}), "not-reported", nil},
		"a look-alike beside": {envelopeWith(t, [2]any{tr, report(1, 1, 0, 0)},
			[2]any{"https://aflock.ai/attestations/test-results/v0.2", report(1, 1, 0, 0)}), "not-reported", nil},
		"the summary at the wrong level": {envelopeWith(t, [2]any{tr, map[string]any{"summary": map[string]int{"total": 1, "passed": 1}}}), "not-reported", nil},
		"not an envelope":                {[]byte("x"), "not-reported", nil},
	} {
		got := CollectionTestResults(tc.raw)
		require.Equal(t, tc.status, got.Status, name)
		names := make([]string, 0, len(got.Failing))
		for _, f := range got.Failing {
			names = append(names, f.Name)
		}
		require.Equal(t, append([]string{}, tc.names...), names, name)
	}
}

func TestCollectionTestResultsIsBounded(t *testing.T) {
	ascii := strings.Repeat("a", maxTestField-1)
	long := ascii + "é" + strings.Repeat("b", 100) // the bound falls inside the two-byte rune
	failing := make([]testresults.FailedTest, 0, maxFailedTests+10)
	for i := 0; i < maxFailedTests+10; i++ {
		failing = append(failing, testresults.FailedTest{Name: long, Suite: "s", Message: long})
	}
	got := CollectionTestResults(envelopeWith(t, [2]any{testresults.Type, report(200, 0, 200, 0, failing...)}))
	require.Equal(t, "failed", got.Status)
	require.Len(t, got.Failing, maxFailedTests)
	f := got.Failing[0]
	require.True(t, f.Clipped)
	require.Equal(t, ascii, f.Name, "the cut drops the rune the bound split, and nothing else")
	require.LessOrEqual(t, len(f.Message), maxTestField)
	require.True(t, bytes.Equal([]byte(f.Name), bytes.ToValidUTF8([]byte(f.Name), nil)), "a clipped field is valid UTF-8")
	require.Equal(t, "s", f.Package)
}

// The failed tests past the ones kept are checked, never held: decoding a body
// that lists fifty times the kept number allocates about what the kept ones
// cost, not what the list costs (#25614).
func TestTestResultsDecodeHoldsOnlyTheKeptTests(t *testing.T) {
	msg := strings.Repeat("m", maxTestField)
	alloc := func(n int) uint64 {
		failing := make([]testresults.FailedTest, n)
		for i := range failing {
			failing[i] = testresults.FailedTest{Name: "TestX", Suite: "s", Message: msg}
		}
		body, err := json.Marshal(report(n, 0, n, 0, failing...))
		require.NoError(t, err)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		p, ok := testResultsIn(body)
		runtime.ReadMemStats(&after)
		require.True(t, ok)
		require.NotNil(t, p)
		return after.TotalAlloc - before.TotalAlloc
	}
	few, many := alloc(maxFailedTests), alloc(50*maxFailedTests)
	t.Logf("bytes allocated decoding %d failed tests: %d; %d failed tests: %d", maxFailedTests, few, 50*maxFailedTests, many)
	require.Less(t, many, 2*few+1<<20, "decoding grows with the tests listed past the %d kept", maxFailedTests)
}

// A failed test past the kept ones is still checked for the attestor's shape:
// a field of the wrong type anywhere in the list refuses the body, as decoding
// the whole list did.
func TestTestResultsPastTheKeptOnesAreStillChecked(t *testing.T) {
	failing := make([]testresults.FailedTest, maxFailedTests+5)
	for i := range failing {
		failing[i] = testresults.FailedTest{Name: "TestX", Suite: "s"}
	}
	good, err := json.Marshal(report(len(failing), 0, len(failing), 0, failing...))
	require.NoError(t, err)
	got, ok := testResultsIn(good)
	require.True(t, ok)
	require.Len(t, got.FailedTests.kept, maxFailedTests)
	require.Equal(t, maxFailedTests+5, got.FailedTests.listed, "every entry is counted")
	for name, last := range map[string]string{
		"a number for a name":  `{"name":5}`,
		"an array for a test":  `[]`,
		"an object for a text": `{"message":{}}`,
	} {
		bad := bytes.Replace(good, []byte(`{"name":"TestX","suite":"s"}]`), []byte(last+`]`), 1)
		require.NotEqual(t, good, bad, name)
		_, ok := testResultsIn(bad)
		require.False(t, ok, name)
	}
}
