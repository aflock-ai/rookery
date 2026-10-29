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

package dagger

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures under testdata/<scenario>/ are real OTLP trace exports, captured
// byte for byte (testdata/record.sh) from Dagger v1.0.0-beta.19 running
// `dagger check --progress report` on github.com/testifysec/dagger-pushgate-demo
// with the dagger.io/go module, on 2026-10-28 (zero re-recorded on 2026-10-29). traces.otlp.gz holds every
// /v1/traces request body the CLI sent, each prefixed with its 4-byte
// big-endian length; report.txt is the CLI's report and exit its exit code.
//
//	cold      tests executed (suite input changed), 7 of 7 pass, exit 0
//	warm      same content again: go test check is a cache hit, exit 0
//	fail      Compare bug: 2 of 7 tests fail, exit 1
//	testsoff  dagger.toml [modules.go.settings] test = ["!**"]: exit 0, PASSED,
//	          and no go test check at all
//	zero      outside a git workspace: no checks selected, exit 1
const goTestCheck = "go/packages/tests/test"

var allTests = []string{
	"TestBuildMetadataIgnored", "TestMajorDominates", "TestNumericBeforeAlphanumeric",
	"TestParse", "TestParseRejects", "TestSpecOrdering", "TestSuiteLoad",
}

func fixtureBodies(t *testing.T, scenario string) [][]byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", scenario, "traces.otlp.gz"))
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	require.NoError(t, err)
	raw, err := io.ReadAll(zr)
	require.NoError(t, err)
	var bodies [][]byte
	for len(raw) > 0 {
		require.GreaterOrEqual(t, len(raw), 4)
		n := binary.BigEndian.Uint32(raw)
		require.GreaterOrEqual(t, len(raw), 4+int(n))
		bodies = append(bodies, raw[4:4+n])
		raw = raw[4+n:]
	}
	require.NotEmpty(t, bodies)
	return bodies
}

func decodeFixture(t *testing.T, scenario string) record {
	t.Helper()
	set := newSpanSet()
	for _, b := range fixtureBodies(t, scenario) {
		require.NoError(t, decodeExportRequest(b, set))
	}
	return buildRecord(set)
}

func findCheck(rec record, path string) *Check {
	for i := range rec.checks {
		if rec.checks[i].Check == path {
			return &rec.checks[i]
		}
	}
	return nil
}

func testNames(c *Check, result string) []string {
	var out []string
	for _, tc := range c.Tests {
		if tc.Result == result {
			out = append(out, tc.Name)
		}
	}
	return out
}

func TestRecordColdRunExecutesTests(t *testing.T) {
	rec := decodeFixture(t, "cold")

	assert.Equal(t, "v1.0.0-beta.19", rec.daggerVersion)
	require.Len(t, rec.invocations, 1)
	assert.Equal(t, Invocation{Command: "dagger check --progress report", Status: "ok", DurationMs: rec.invocations[0].DurationMs}, rec.invocations[0])
	assert.Equal(t, Summary{Checks: 2, ChecksPassed: 2, ChecksCached: 1, Tests: 7, TestsPassed: 7}, rec.summary)

	c := findCheck(rec, goTestCheck)
	require.NotNil(t, c)
	assert.True(t, c.Passed)
	assert.Equal(t, "ok", c.Status)
	assert.False(t, c.Cached, "the suite input changed, so the test runner ran")
	assert.Contains(t, c.Processes, []string{"otelgotest", "./semver"})
	// Batching: one check span covers all seven selected tests.
	assert.ElementsMatch(t, allTests, c.Params["go-test"])
	assert.Equal(t, []string{"semver"}, c.Params["go-package"])
	assert.Equal(t, allTests, testNames(c, "pass"))
	for _, tc := range c.Tests {
		assert.Equal(t, "github.com/testifysec/dagger-pushgate-demo/semver", tc.Suite)
	}
	assert.NotEmpty(t, c.InputDigests)
	assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, c.InputKey)
	assert.GreaterOrEqual(t, c.DurationMs, int64(2000), "the suite is padded to 2 s")

	stale := findCheck(rec, "go/packages/generate/stale")
	require.NotNil(t, stale)
	assert.True(t, stale.Passed)
	assert.True(t, stale.Cached)
	assert.Empty(t, stale.Tests)
}

func TestRecordWarmRunIsACacheHitOnTheSameInputs(t *testing.T) {
	cold, warm := decodeFixture(t, "cold"), decodeFixture(t, "warm")

	c := findCheck(warm, goTestCheck)
	require.NotNil(t, c)
	assert.True(t, c.Passed)
	assert.True(t, c.Cached, "same content: Dagger served the test exec from cache")
	assert.Empty(t, c.Tests, "a cache hit runs no tests, so the trace has none")
	assert.Empty(t, c.Processes)
	assert.ElementsMatch(t, allTests, c.Params["go-test"], "the selection is in the check link even on a cache hit")
	assert.Equal(t, findCheck(cold, goTestCheck).InputKey, c.InputKey, "same source content, same input key")
	assert.Equal(t, Summary{Checks: 2, ChecksPassed: 2, ChecksCached: 2}, warm.summary)
}

func TestRecordFailingTestsAreRecordedAsFailed(t *testing.T) {
	rec := decodeFixture(t, "fail")

	c := findCheck(rec, goTestCheck)
	require.NotNil(t, c)
	assert.False(t, c.Passed)
	assert.Equal(t, "error", c.Status)
	assert.False(t, c.Cached)
	assert.Equal(t, []string{"TestNumericBeforeAlphanumeric", "TestSpecOrdering"}, testNames(c, "fail"))
	assert.Len(t, testNames(c, "pass"), 5)
	// The source changed, so the generate-is-fresh check ran again too: nothing is cached.
	assert.False(t, findCheck(rec, "go/packages/generate/stale").Cached)
	assert.Equal(t, Summary{Checks: 2, ChecksPassed: 1, ChecksFailed: 1, Tests: 7, TestsPassed: 5, TestsFailed: 2}, rec.summary)
	require.Len(t, rec.invocations, 1)
	assert.Equal(t, "error", rec.invocations[0].Status)
	assert.NotEqual(t, findCheck(decodeFixture(t, "cold"), goTestCheck).InputKey, c.InputKey, "the source changed, so the input key changed")
}

func TestRecordTestsSwitchedOffHasNoGoTestCheck(t *testing.T) {
	rec := decodeFixture(t, "testsoff")

	// Dagger reports PASSED and exits 0: every selected check passed, and the
	// tests were never selected. The record shows the absence.
	assert.Nil(t, findCheck(rec, goTestCheck))
	assert.Equal(t, Summary{Checks: 1, ChecksPassed: 1, ChecksCached: 1}, rec.summary)
	require.Len(t, rec.invocations, 1)
	assert.Equal(t, "ok", rec.invocations[0].Status)
}

func TestRecordZeroChecks(t *testing.T) {
	rec := decodeFixture(t, "zero")

	assert.Empty(t, rec.checks)
	assert.Equal(t, Summary{}, rec.summary)
	require.Len(t, rec.invocations, 1)
	assert.Equal(t, "error", rec.invocations[0].Status)
	assert.Equal(t, "v1.0.0-beta.19", rec.daggerVersion)
}

func TestRecordIsDeterministicAcrossExportOrder(t *testing.T) {
	bodies := fixtureBodies(t, "cold")
	fwd, rev := newSpanSet(), newSpanSet()
	for i := range bodies {
		require.NoError(t, decodeExportRequest(bodies[i], fwd))
		require.NoError(t, decodeExportRequest(bodies[len(bodies)-1-i], rev))
	}
	assert.Equal(t, buildRecord(fwd), buildRecord(rev))
}

func TestDecodeRejectsTruncatedBody(t *testing.T) {
	body := fixtureBodies(t, "cold")[0]
	err := decodeExportRequest(body[:len(body)/2], newSpanSet())
	assert.Error(t, err)
}

func TestDecodeIgnoresNonTraceBytes(t *testing.T) {
	// Bytes that are not protobuf at all must error, not panic.
	assert.Error(t, decodeExportRequest(bytes.Repeat([]byte{0xff}, 64), newSpanSet()))
}

func TestParseCheckLink(t *testing.T) {
	path, params := parseCheckLink("dag://?check=go/packages/tests/test&go-package=semver&go-test=TestA&go-test=TestB")
	assert.Equal(t, goTestCheck, path)
	assert.Equal(t, map[string][]string{"go-package": {"semver"}, "go-test": {"TestA", "TestB"}}, params)

	path, params = parseCheckLink("dag://?check=lint")
	assert.Equal(t, "lint", path)
	assert.Nil(t, params)
}
