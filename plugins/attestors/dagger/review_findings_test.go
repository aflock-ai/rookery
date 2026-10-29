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
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

func goTestsPolicy(t *testing.T) []policy.RegoPolicy {
	t.Helper()
	module, err := os.ReadFile(filepath.Join("testdata", "policy", "go-tests-ran.rego"))
	require.NoError(t, err)
	return []policy.RegoPolicy{{Name: "dagger-go-tests", Module: module}}
}

// A check with no exec observations under it is not cached: "cached" needs a
// cache hit on record. Otherwise a check whose execution spans were simply
// missing would read as a cache hit and be admitted without test results.
func TestCachedNeedsAffirmativeEvidence(t *testing.T) {
	set := newSpanSet()
	set.addAll([]decoded{
		{sp: &span{traceID: "t", id: "root", name: "dagger check"}},
		{sp: &span{traceID: "t", id: "c1", parent: "root", status: statusOK, attrs: map[string]any{
			attrCheckName: "dag://?check=go/packages/tests/test&go-test=TestA", attrCheckPassed: true,
		}}},
	})
	rec := buildRecord(set)
	require.Len(t, rec.checks, 1)
	assert.False(t, rec.checks[0].Cached, "no exec observed is not a cache hit")

	a := New()
	a.Checks, a.Summary = rec.checks, rec.summary
	err := policy.EvaluateRegoPolicy(a, goTestsPolicy(t))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reported no passing test")
}

// A capture over the span cap is marked truncated, and the example policy
// refuses it: the cap could have dropped a failing check.
func TestTruncatedCaptureIsRefused(t *testing.T) {
	// A cap every single export fits under, but the run as a whole does not.
	most := 0
	for _, b := range fixtureBodies(t, "cold") {
		one := newSpanSet()
		require.NoError(t, decodeExportRequest(b, one))
		most = max(most, one.received)
	}
	orig := maxSpans
	maxSpans = most
	t.Cleanup(func() { maxSpans = orig })

	a, done := runUnderCilock(t, "cold")
	require.NoError(t, done.Error)
	assert.True(t, a.Receiver.Truncated)
	err := policy.EvaluateRegoPolicy(a, goTestsPolicy(t))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "truncated")
}

func TestPartlyRefusedCaptureIsRefused(t *testing.T) {
	a, done := runUnderCilock(t, "cold")
	require.NoError(t, done.Error)
	a.Receiver.Rejected = []string{"trace export did not decode: truncated protobuf message"}
	err := policy.EvaluateRegoPolicy(a, goTestsPolicy(t))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refused part of the dagger trace")
}

// A request that fails to decode changes nothing: valid spans ahead of the
// bad bytes are not merged, and do not replace spans already held.
func TestRejectedExportLeavesTheSetUnchanged(t *testing.T) {
	bodies := fixtureBodies(t, "cold")
	set := newSpanSet()
	require.NoError(t, decodeExportRequest(bodies[0], set))
	before := len(set.spans)
	received := set.received

	bad := append(append([]byte(nil), bodies[len(bodies)-1]...), 0x0a, 0xff) // a field that runs off the end
	require.Error(t, decodeExportRequest(bad, set))
	assert.Equal(t, before, len(set.spans))
	assert.Equal(t, received, set.received)
}

// Parent links come from any local sender, so they can loop. Building the
// record must terminate.
func TestCyclicParentsTerminate(t *testing.T) {
	set := newSpanSet()
	set.addAll([]decoded{
		{sp: &span{traceID: "t", id: "self", parent: "self", attrs: map[string]any{attrCheckName: "dag://?check=a", attrCheckPassed: true}}},
		{sp: &span{traceID: "t", id: "x", parent: "y", attrs: map[string]any{attrCheckName: "dag://?check=b", attrCheckPassed: true}}},
		{sp: &span{traceID: "t", id: "y", parent: "x", attrs: map[string]any{}}},
	})
	rec := buildRecord(set)
	assert.Len(t, rec.checks, 2)
}

// The same check run on two inputs is listed in one order every time and gets
// one subject per input.
func TestRepeatedCheckNamesAreOrderedAndKeepEveryInput(t *testing.T) {
	mk := func(id, digest string) []decoded {
		return []decoded{
			{sp: &span{traceID: "t", id: id, parent: "root", status: statusOK, attrs: map[string]any{attrCheckName: "dag://?check=lint", attrCheckPassed: true}}},
			{sp: &span{traceID: "t", id: id + "-dir", parent: id, attrs: map[string]any{attrContentDigest: "sha256:" + digest}}},
		}
	}
	first := ""
	for i := 0; i < 20; i++ {
		set := newSpanSet()
		set.addAll(append(append([]decoded{{sp: &span{traceID: "t", id: "root", name: "dagger check"}}},
			mk("a", "1111111111111111111111111111111111111111111111111111111111111111")...),
			mk("b", "2222222222222222222222222222222222222222222222222222222222222222")...))
		rec := buildRecord(set)
		require.Len(t, rec.checks, 2)
		order := rec.checks[0].InputKey + rec.checks[1].InputKey
		if first == "" {
			first = order
		}
		assert.Equal(t, first, order)

		a := New()
		a.Checks = rec.checks
		subjects := a.Subjects()
		assert.Len(t, subjects, 2, "one subject per input, none overwritten")
		for name := range subjects {
			assert.Contains(t, name, "dagger:input:dag://?check=lint@sha256:")
		}
	}
}

// A test with no suite (the field is optional) that failed must still be
// refused: an undefined field must not make the deny rule vanish.
func TestSuitelessFailingTestIsRefused(t *testing.T) {
	a := New()
	a.Receiver = Receiver{Requests: 1}
	a.Checks = []Check{{
		Name: "dag://?check=go/packages/tests/test&go-test=TestA&go-test=TestB", Check: goTestCheck,
		Params: map[string][]string{"go-test": {"TestA", "TestB"}}, Passed: true, Status: "ok",
		InputDigests: []string{}, Tests: []Test{{Suite: "s", Name: "TestA", Result: "pass"}, {Name: "TestB", Result: "fail"}},
	}}
	err := policy.EvaluateRegoPolicy(a, goTestsPolicy(t))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TestB: fail")
}

// An export still in flight when the stop timeout runs out is recorded as a
// rejection, and stop returns only after its handler has.
func TestStopWithAnExportInFlightIsARejection(t *testing.T) {
	orig := stopTimeout
	stopTimeout = 100 * time.Millisecond
	t.Cleanup(func() { stopTimeout = orig })

	r, err := startReceiver()
	require.NoError(t, err)
	pr, pw := io.Pipe()
	go func() {
		req, _ := http.NewRequest(http.MethodPost, r.endpoint+"/v1/traces", pr) //nolint:noctx // test
		req.Header.Set("Content-Type", "application/x-protobuf")
		req.ContentLength = 1 << 20
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	_, _ = pw.Write([]byte{0x0a}) // the request is open and its body unfinished
	for i := 0; i < 200 && !inflight(r); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	require.True(t, inflight(r), "the handler should be reading the body")
	r.stop()
	_ = pw.Close()

	r.mu.Lock()
	defer r.mu.Unlock()
	assert.Contains(t, strings.Join(r.rejected, "\n"), "in flight")
	assert.Zero(t, r.requests)
}

// inflight reports whether an export handler is running.
func inflight(r *receiver) bool {
	done := make(chan struct{})
	go func() { r.inflight.Wait(); close(done) }()
	select {
	case <-done:
		return false
	case <-time.After(5 * time.Millisecond):
		return true
	}
}

// Invocations with the same command, and tests with the same suite and name,
// are listed in one order every time.
func TestTiesAreOrderedDeterministically(t *testing.T) {
	first := ""
	for i := 0; i < 20; i++ {
		set := newSpanSet()
		set.addAll([]decoded{
			{sp: &span{traceID: "t1", id: "r", name: "dagger check", status: statusOK, end: 2e6}},
			{sp: &span{traceID: "t2", id: "r", name: "dagger check", status: statusError, end: 1e6}},
			{sp: &span{traceID: "t1", id: "c", parent: "r", attrs: map[string]any{attrCheckName: "dag://?check=go/packages/tests/test", attrCheckPassed: false}}},
			{sp: &span{traceID: "t1", id: "x1", parent: "c", attrs: map[string]any{attrTestCase: "TestA", attrTestSuite: "s", attrTestResult: "pass"}}},
			{sp: &span{traceID: "t1", id: "x2", parent: "c", status: statusError, attrs: map[string]any{attrTestCase: "TestA", attrTestSuite: "s"}}},
		})
		rec := buildRecord(set)
		require.Len(t, rec.invocations, 2)
		require.Len(t, rec.checks, 1)
		got := fmt.Sprint(rec.invocations, rec.checks[0].Tests)
		if first == "" {
			first = got
		}
		assert.Equal(t, first, got)
	}
}

// Two copies of one span with the same end time and conflicting verdicts
// merge to the failing one in either arrival order.
func TestEqualEndDuplicatesMergeToTheFailure(t *testing.T) {
	root := decoded{sp: &span{traceID: "t", id: "r", name: "dagger check"}}
	pass := decoded{sp: &span{traceID: "t", id: "c", parent: "r", status: statusOK, end: 5, attrs: map[string]any{attrCheckName: "dag://?check=x", attrCheckPassed: true}}}
	fail := decoded{sp: &span{traceID: "t", id: "c", parent: "r", status: statusError, end: 5, attrs: map[string]any{attrCheckName: "dag://?check=x", attrCheckPassed: false}}}
	for _, order := range [][]decoded{{root, pass, fail}, {root, fail, pass}} {
		set := newSpanSet()
		set.addAll(order)
		rec := buildRecord(set)
		require.Len(t, rec.checks, 1)
		assert.False(t, rec.checks[0].Passed)
		assert.Equal(t, "error", rec.checks[0].Status)
	}
}

// An ERROR test span is a failure even if it also says "pass", so a
// conflicting duplicate cannot turn a failure into a pass.
func TestErrorTestSpanIsAFailureWhateverItsResult(t *testing.T) {
	root := decoded{sp: &span{traceID: "t", id: "r", name: "dagger check"}}
	check := decoded{sp: &span{traceID: "t", id: "c", parent: "r", status: statusOK, attrs: map[string]any{attrCheckName: "dag://?check=go/packages/tests/test", attrCheckPassed: true}}}
	errPass := decoded{sp: &span{traceID: "t", id: "x", parent: "c", status: statusError, end: 5, attrs: map[string]any{attrTestCase: "TestA", attrTestResult: "pass"}}}
	unsetFail := decoded{sp: &span{traceID: "t", id: "x", parent: "c", status: statusUnset, end: 5, attrs: map[string]any{attrTestCase: "TestA", attrTestResult: "fail"}}}
	for _, order := range [][]decoded{{root, check, errPass, unsetFail}, {root, check, unsetFail, errPass}} {
		set := newSpanSet()
		set.addAll(order)
		rec := buildRecord(set)
		require.Len(t, rec.checks, 1)
		require.Len(t, rec.checks[0].Tests, 1)
		assert.Equal(t, "fail", rec.checks[0].Tests[0].Result)
	}
}

// One export holding more spans than the whole-run cap is refused before it
// is merged, and changes nothing.
func TestOversizedExportIsRefusedWhole(t *testing.T) {
	orig := maxSpans
	maxSpans = 10
	t.Cleanup(func() { maxSpans = orig })

	set := newSpanSet()
	err := decodeExportRequest(fixtureBodies(t, "cold")[0], set)
	require.ErrorIs(t, err, errSpanBudget)
	assert.Empty(t, set.spans)
	assert.Zero(t, set.received)
}

// Spans that are few but large are bounded by bytes: past the byte budget
// the capture is marked truncated, which the example policy refuses.
func TestByteBudgetTruncates(t *testing.T) {
	orig := maxBytes
	maxBytes = 4096
	t.Cleanup(func() { maxBytes = orig })

	set := newSpanSet()
	big := string(make([]byte, 1500))
	for i := 0; i < 5; i++ {
		set.addAll([]decoded{{sp: &span{traceID: "t", id: fmt.Sprint(i), name: big}}})
	}
	assert.True(t, set.truncated)
	assert.LessOrEqual(t, set.bytes, maxBytes)
	assert.Less(t, len(set.spans), 5)
}

// Distinct versions count against the budget and are capped, so repeated
// exports of one span with ever-new large versions cannot grow memory.
func TestVersionsAreBudgeted(t *testing.T) {
	set := newSpanSet()
	big := string(make([]byte, 1000))
	for i := 0; i < 100; i++ {
		set.addAll([]decoded{{sp: &span{traceID: "t", id: "same", name: "x"}, version: fmt.Sprint(i, big)}})
	}
	assert.True(t, set.truncated)
	assert.LessOrEqual(t, len(set.versions), maxVersions)
}

// A chain of nested checks, each over its own test, is walked once per span:
// every check reports only the test beneath it, not every test below.
func TestNestedChecksStayLinear(t *testing.T) {
	const depth = 3000
	batch := []decoded{{sp: &span{traceID: "t", id: "r", name: "dagger check"}}}
	parent := "r"
	for i := 0; i < depth; i++ {
		c := fmt.Sprint("c", i)
		batch = append(batch,
			decoded{sp: &span{traceID: "t", id: c, parent: parent, attrs: map[string]any{attrCheckName: fmt.Sprint("dag://?check=c", i), attrCheckPassed: true}}},
			decoded{sp: &span{traceID: "t", id: fmt.Sprint("x", i), parent: c, attrs: map[string]any{attrTestCase: "T", attrTestResult: "pass"}}},
		)
		parent = c
	}
	set := newSpanSet()
	set.addAll(batch)
	start := time.Now()
	rec := buildRecord(set)
	assert.Less(t, time.Since(start), 10*time.Second)
	require.Len(t, rec.checks, depth)
	assert.Equal(t, depth, rec.summary.Tests, "each test is counted under one check")
}

// A rejection reason quoting a sender's header is cut to a bounded length.
func TestRejectionReasonsAreBounded(t *testing.T) {
	r, err := startReceiver()
	require.NoError(t, err)
	defer r.stop()
	req, err := http.NewRequest(http.MethodPost, r.endpoint+"/v1/traces", strings.NewReader("")) //nolint:noctx // test
	require.NoError(t, err)
	req.Header.Set("Content-Type", strings.Repeat("x", 4000))
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	require.Len(t, r.rejected, 1)
	assert.LessOrEqual(t, len(r.rejected[0]), maxReason+3)
}

// A check whose link spells another check's qualified subject name cannot
// collide with it: every input survives, the same way every time.
func TestSubjectNamesCannotCollide(t *testing.T) {
	A := "1111111111111111111111111111111111111111111111111111111111111111"
	B := "2222222222222222222222222222222222222222222222222222222222222222"
	C := "3333333333333333333333333333333333333333333333333333333333333333"
	a := New()
	a.Checks = []Check{
		{Name: "L", InputKey: "sha256:" + A},
		{Name: "L", InputKey: "sha256:" + B},
		{Name: "L@sha256:" + A, InputKey: "sha256:" + C},
	}
	for i := 0; i < 20; i++ {
		subjects := a.Subjects()
		require.Len(t, subjects, 3)
		keys := map[string]bool{}
		for _, ds := range subjects {
			for _, v := range ds {
				keys[v] = true
			}
		}
		assert.Equal(t, map[string]bool{A: true, B: true, C: true}, keys)
	}
}

// Array attribute values are not built, so they cannot hide memory from
// the byte budget.
func TestArrayAttributesAreNotKept(t *testing.T) {
	v, err := decodeScalar(protowireArray(100000))
	require.NoError(t, err)
	assert.Nil(t, v)
}

// protowireArray encodes an AnyValue holding an array of n empty strings.
func protowireArray(n int) []byte {
	var arr []byte
	for i := 0; i < n; i++ {
		empty := protowire.AppendTag(nil, fAnyString, protowire.BytesType)
		empty = protowire.AppendBytes(empty, nil)
		arr = protowire.AppendTag(arr, 1, protowire.BytesType)
		arr = protowire.AppendBytes(arr, empty)
	}
	out := protowire.AppendTag(nil, 5, protowire.BytesType)
	return protowire.AppendBytes(out, arr)
}
