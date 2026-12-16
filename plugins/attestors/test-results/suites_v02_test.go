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

package testresults

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// judge docs/design/planned/test-results-suites-v02.md.

func attestWith(t *testing.T, name string, v02 bool) *Attestor {
	t.Helper()
	tmp := t.TempDir()
	src := mustReadFile(t, filepath.Join("testdata", name))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, name), src, 0o644)) //nolint:gosec // test fixture
	att := New()
	att.v02 = v02
	ctx := newCtxWithProduct(t, tmp, name, src, att)
	require.NoError(t, ctx.RunAttestors())
	return att
}

// Without the switch the body is v0.1, byte for byte: no suites key.
func TestV01BodyCarriesNoSuitesWithoutTheSwitch(t *testing.T) {
	for _, fx := range []string{"junit-failing.xml", "ctrf-failing.json", "junit-node-test.xml"} {
		att := attestWith(t, fx, false)
		assert.Equal(t, Type, att.Type(), fx)
		b, err := json.Marshal(att)
		require.NoError(t, err)
		assert.NotContains(t, string(b), `"suites"`, fx)
	}
}

func TestV02SwitchSignsSuitesUnderV02(t *testing.T) {
	att := attestWith(t, "junit-failing.xml", true)
	assert.Equal(t, TypeV02, att.Type())
	assert.Equal(t, []SuiteResult{{Name: "example.com/junitgen", Total: 6, Passed: 3, Failed: 2, Skipped: 1}}, att.Predicate.Suites)
	b, err := json.Marshal(att)
	require.NoError(t, err)
	assert.Contains(t, string(b), `"suites":[{"name":"example.com/junitgen","total":6,"passed":3,"failed":2,"errors":0,"skipped":1}]`)

	schema, err := json.Marshal(att.Schema())
	require.NoError(t, err)
	assert.Contains(t, string(schema), `"suites"`)
}

func TestV02IsAnOptionAndDecodesThroughTheFactory(t *testing.T) {
	var found bool
	for _, e := range attestation.RegistrationEntries() {
		if e.Name != Name {
			continue
		}
		for _, o := range e.Options {
			found = found || o.Name() == "v02"
		}
	}
	assert.True(t, found, "--attestor-test-results-v02 is not registered")
	f, ok := attestation.FactoryByType(TypeV02)
	require.True(t, ok, "a stored v0.2 envelope must decode")
	assert.Equal(t, Name, f().Name())
	// No equivalence: a v0.1 pin never reads a v0.2 body, nor the reverse.
	assert.NotContains(t, attestation.EquivalentTypes(Type), TypeV02)
	assert.NotContains(t, attestation.EquivalentTypes(TypeV02), Type)
}

// A nested failure counts against its top-level suite; root cases name no suite.
func TestSuitesNestedAndRootCases(t *testing.T) {
	att := attestWith(t, "junit-node-test.xml", true)
	require.Len(t, att.Predicate.Suites, 1)
	s := att.Predicate.Suites[0]
	assert.Equal(t, "parser", s.Name)
	assert.Equal(t, 1, s.Failed)
	assert.Equal(t, 0, s.Passed+s.Failed+s.Errors+s.Skipped-s.Total)
}

func TestSuitesDuplicateNamesAreSummedNeverHidden(t *testing.T) {
	pred, _, err := parseJUnit([]byte(`<testsuites>
<testsuite name="b"><testcase name="x"/></testsuite>
<testsuite name="a"><testcase name="x"/></testsuite>
<testsuite name="b"><testcase name="x"><failure message="no"/></testcase></testsuite>
<testsuite name="z" tests="0"></testsuite>
</testsuites>`))
	require.NoError(t, err)
	assert.Equal(t, []SuiteResult{
		{Name: "a", Total: 1, Passed: 1},
		{Name: "b", Total: 2, Passed: 1, Failed: 1},
		{Name: "z"},
	}, pred.Suites)
}

func TestSuitesCTRFGroupsBySuiteAndAnUnknownStatusIsNoPass(t *testing.T) {
	pred, _, err := parseCTRF([]byte(`{"results":{"tool":{"name":"x"},"tests":[
{"name":"1","status":"passed","suite":"p"},
{"name":"2","status":"weird","suite":"p"},
{"name":"3","status":"pending","suite":"q"},
{"name":"4","status":"failed","suite":"q"},
{"name":"5","status":"passed"}]}}`))
	require.NoError(t, err)
	assert.Equal(t, []SuiteResult{
		{Name: "p", Total: 2, Passed: 1, Errors: 1},
		{Name: "q", Total: 2, Failed: 1, Skipped: 1},
	}, pred.Suites)
}

// The sweep: over random reports, the recorded suites are exactly the
// top-level suites the report holds (none dropped, none invented), and
// their counts add up to the summary when no root case or root claim
// intervenes.
func TestSuitesSweepJUnitEveryPackageThatRanAndNoOther(t *testing.T) {
	rng := rand.New(rand.NewSource(25541)) //nolint:gosec // deterministic sweep
	outcomes := []string{"", `<failure message="f"/>`, `<error message="e"/>`, `<skipped/>`}
	for iter := 0; iter < 300; iter++ {
		var b strings.Builder
		b.WriteString("<testsuites>")
		want := map[string]bool{}
		rootCases := rng.Intn(4) == 0
		if rootCases {
			b.WriteString(`<testcase name="root"/>`)
		}
		for i, n := 0, rng.Intn(12); i < n; i++ {
			name := fmt.Sprintf("example.com/m/pkg%d", rng.Intn(8))
			want[name] = true
			fmt.Fprintf(&b, `<testsuite name=%q>`, name)
			for c, k := 0, rng.Intn(4); c < k; c++ {
				fmt.Fprintf(&b, `<testcase name="c%d">%s</testcase>`, c, outcomes[rng.Intn(len(outcomes))])
			}
			if rng.Intn(3) == 0 {
				fmt.Fprintf(&b, `<testsuite name="nested"><testcase name="n">%s</testcase></testsuite>`, outcomes[rng.Intn(len(outcomes))])
			}
			b.WriteString("</testsuite>")
		}
		b.WriteString("</testsuites>")
		if len(want) == 0 && !rootCases {
			continue
		}
		pred, _, err := parseJUnit([]byte(b.String()))
		require.NoError(t, err, b.String())

		var sum Summary
		for _, s := range pred.Suites {
			sum.Total += s.Total
			sum.Passed += s.Passed
			sum.Failed += s.Failed
			sum.Errors += s.Errors
			sum.Skipped += s.Skipped
			assert.Equal(t, s.Total, s.Passed+s.Failed+s.Errors+s.Skipped, b.String())
		}
		assert.Equal(t, sortedKeys(want), suiteNames(pred), b.String())
		if !rootCases && pred.Summary.Total > 0 {
			sum.DurationSeconds = pred.Summary.DurationSeconds
			assert.Equal(t, pred.Summary, sum, b.String())
		}
	}
}

func TestSuitesSweepCTRFEveryNamedSuiteAndNoOther(t *testing.T) {
	rng := rand.New(rand.NewSource(25541)) //nolint:gosec // deterministic sweep
	statuses := []string{"passed", "failed", "skipped", "pending", "other"}
	for iter := 0; iter < 300; iter++ {
		type test struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Suite  string `json:"suite,omitempty"`
		}
		var tests []test
		want := map[string]bool{}
		for i, n := 0, 1+rng.Intn(15); i < n; i++ {
			suite := ""
			if rng.Intn(5) > 0 {
				suite = fmt.Sprintf("s%d", rng.Intn(6))
				want[suite] = true
			}
			tests = append(tests, test{Name: fmt.Sprint(i), Status: statuses[rng.Intn(len(statuses))], Suite: suite})
		}
		doc, err := json.Marshal(map[string]any{"results": map[string]any{"tool": map[string]string{"name": "x"}, "tests": tests}})
		require.NoError(t, err)
		pred, _, err := parseCTRF(doc)
		require.NoError(t, err)
		assert.Equal(t, sortedKeys(want), suiteNames(pred), string(doc))
	}
}

func suiteNames(pred Predicate) []string {
	out := make([]string, 0, len(pred.Suites))
	for _, s := range pred.Suites {
		out = append(out, s.Name)
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
