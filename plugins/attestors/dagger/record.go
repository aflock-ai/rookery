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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

// Invocation is one Dagger CLI command seen in the trace: a root span. A
// wrapped script that runs `dagger check -l` and then `dagger check` shows two.
type Invocation struct {
	Command    string `json:"command"`
	Status     string `json:"status"`
	DurationMs int64  `json:"durationMs"`
}

// Check is one Dagger check span. Dagger batches: one check can cover several
// selections, e.g. a single go/packages/tests/test check runs every go-test
// listed in Params, and reports each test under Tests.
type Check struct {
	// Name is the check's full link as Dagger names it,
	// dag://?check=<path>&<param>=<value>...
	Name string `json:"name"`
	// Check is the path part of Name, e.g. go/packages/tests/test.
	Check  string              `json:"check"`
	Params map[string][]string `json:"params,omitempty"`
	// Passed is Dagger's dagger.io/check.passed and an OTLP status other than
	// ERROR. Status is that OTLP status: ok, error or unset.
	Passed     bool   `json:"passed"`
	Status     string `json:"status"`
	DurationMs int64  `json:"durationMs"`
	// Cached is true only on affirmative evidence: at least one
	// Container.withExec beneath the check was a cache hit, none executed, and
	// no process started. A check with no exec observations at all is not
	// cached. A cached check reports no Tests, because the test runner did not
	// run.
	Cached bool `json:"cached"`
	// Processes is the argv of each process the check started.
	Processes [][]string `json:"processes,omitempty"`
	// InputDigests are the sha256 content digests of the host directories the
	// check read. InputKey is sha256 over those digests joined by newlines:
	// two checks with the same InputKey read the same source content.
	InputDigests []string `json:"inputDigests"`
	InputKey     string   `json:"inputKey,omitempty"`
	Tests        []Test   `json:"tests"`
}

// Test is one test case the check's runner reported.
type Test struct {
	Suite string `json:"suite,omitempty"`
	Name  string `json:"name"`
	// Result is "fail" for a case whose span status is ERROR (Dagger's Go
	// runner reports a failing case that way), else the runner's
	// test.case.result.status (pass, fail, skip), else "unknown".
	Result string `json:"result"`
}

// Summary counts the record.
type Summary struct {
	Checks       int `json:"checks"`
	ChecksPassed int `json:"checksPassed"`
	ChecksFailed int `json:"checksFailed"`
	ChecksCached int `json:"checksCached"`
	Tests        int `json:"tests"`
	TestsPassed  int `json:"testsPassed"`
	TestsFailed  int `json:"testsFailed"`
}

func statusName(code int) string {
	switch code {
	case statusOK:
		return "ok"
	case statusError:
		return "error"
	default:
		return "unset"
	}
}

func durationMs(sp *span) int64 {
	if sp.end < sp.start {
		return 0
	}
	return int64((sp.end - sp.start) / 1e6) //nolint:gosec // G115: nanosecond span length
}

// parseCheckLink splits dag://?check=<path>&k=v... into the path and the
// remaining parameters, keeping each parameter's values in link order.
func parseCheckLink(link string) (string, map[string][]string) {
	u, err := url.Parse(link)
	if err != nil {
		return "", nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", nil
	}
	path := ""
	if v := q["check"]; len(v) > 0 {
		path = v[0]
	}
	delete(q, "check")
	if len(q) == 0 {
		return path, nil
	}
	return path, q
}

type record struct {
	daggerVersion string
	invocations   []Invocation
	checks        []Check
	summary       Summary
}

// spanTree indexes a span set by parent.
type spanTree struct {
	children map[string][]*span
	roots    []*span
}

func spanKey(sp *span) string { return sp.traceID + "/" + sp.id }

func indexSpans(spans map[string]*span) spanTree {
	t := spanTree{children: map[string][]*span{}}
	for _, sp := range spans {
		parent := sp.traceID + "/" + sp.parent
		if _, ok := spans[parent]; ok && sp.parent != "" {
			t.children[parent] = append(t.children[parent], sp)
			continue
		}
		t.roots = append(t.roots, sp)
	}
	return t
}

// buildRecord turns the spans of one run into the predicate's fields.
func buildRecord(set *spanSet) record {
	set.mu.Lock()
	defer set.mu.Unlock()
	tree := indexSpans(set.spans)

	var rec record
	versions := make([]string, 0, len(set.versions))
	for v := range set.versions {
		versions = append(versions, v)
	}
	sort.Strings(versions)
	rec.daggerVersion = strings.Join(versions, ",")

	// Only roots that are Dagger CLI commands are invocations; an engine span
	// whose parent was never exported would otherwise show as a root too.
	for _, r := range tree.roots {
		if strings.HasPrefix(r.name, "dagger ") {
			rec.invocations = append(rec.invocations, Invocation{Command: r.name, Status: statusName(r.status), DurationMs: durationMs(r)})
		}
	}
	sort.Slice(rec.invocations, func(i, j int) bool {
		a, b := rec.invocations[i], rec.invocations[j]
		if a.Command != b.Command {
			return a.Command < b.Command
		}
		if a.Status != b.Status {
			return a.Status < b.Status
		}
		return a.DurationMs < b.DurationMs
	})

	for _, sp := range set.spans {
		if name, ok := sp.attrs[attrCheckName].(string); ok {
			rec.checks = append(rec.checks, buildCheck(sp, name, tree))
		}
	}
	sort.Slice(rec.checks, func(i, j int) bool { return checkLess(rec.checks[i], rec.checks[j]) })
	rec.summary = summarize(rec.checks)
	return rec
}

// checkLess is a total order on checks, so the same check run twice (say, on
// two inputs) is listed the same way every time.
func checkLess(a, b Check) bool {
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.InputKey != b.InputKey {
		return a.InputKey < b.InputKey
	}
	if a.Passed != b.Passed {
		return !a.Passed
	}
	if a.Cached != b.Cached {
		return !a.Cached
	}
	if a.DurationMs != b.DurationMs {
		return a.DurationMs < b.DurationMs
	}
	if len(a.Tests) != len(b.Tests) {
		return len(a.Tests) < len(b.Tests)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) < string(jb)
}

func summarize(checks []Check) Summary {
	var s Summary
	for _, c := range checks {
		s.Checks++
		if c.Passed {
			s.ChecksPassed++
		} else {
			s.ChecksFailed++
		}
		if c.Cached {
			s.ChecksCached++
		}
		for _, t := range c.Tests {
			s.Tests++
			switch t.Result {
			case "pass":
				s.TestsPassed++
			case "fail":
				s.TestsFailed++
			}
		}
	}
	return s
}

// checkWalk accumulates what the spans beneath one check show.
type checkWalk struct {
	c        *Check
	inputs   map[string]bool
	executed bool
	cacheHit bool
}

func (w *checkWalk) visit(d *span) {
	switch d.name {
	case "Container.withExec":
		switch outcome, _ := d.attrs[attrCacheOutcome].(string); outcome {
		case "executed":
			w.executed = true
		case "hit":
			w.cacheHit = true
		}
	case "exec.processRun":
		w.executed = true
		var argv []string
		if raw, ok := d.attrs[attrExecArgv].(string); ok && json.Unmarshal([]byte(raw), &argv) == nil {
			w.c.Processes = append(w.c.Processes, argv)
		}
	}
	// Only directories read from the host carry a sha256 content digest;
	// engine-internal results carry xxh3 digests.
	if cd, ok := d.attrs[attrContentDigest].(string); ok && strings.HasPrefix(cd, "sha256:") {
		w.inputs[cd] = true
	}
	if tc, ok := d.attrs[attrTestCase].(string); ok {
		w.c.Tests = append(w.c.Tests, testOf(d, tc))
	}
}

func testOf(d *span, name string) Test {
	suite, _ := d.attrs[attrTestSuite].(string)
	result, _ := d.attrs[attrTestResult].(string)
	switch {
	case d.status == statusError:
		// An ERROR span is a failure whatever result it also carries.
		result = "fail"
	case result == "":
		result = "unknown"
	}
	return Test{Suite: suite, Name: name, Result: strings.ToLower(result)}
}

func buildCheck(sp *span, name string, tree spanTree) Check {
	path, params := parseCheckLink(name)
	passed, _ := sp.attrs[attrCheckPassed].(bool)
	c := Check{
		Name:         name,
		Check:        path,
		Params:       params,
		Passed:       passed && sp.status != statusError,
		Status:       statusName(sp.status),
		DurationMs:   durationMs(sp),
		InputDigests: []string{},
		Tests:        []Test{},
	}
	w := &checkWalk{c: &c, inputs: map[string]bool{}}
	// The receiver takes spans from any local sender, so the parent links can
	// form a cycle; each span is visited at most once.
	seen := map[string]bool{spanKey(sp): true}
	stack := append([]*span(nil), tree.children[spanKey(sp)]...)
	for len(stack) > 0 {
		d := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[spanKey(d)] {
			continue
		}
		seen[spanKey(d)] = true
		// A nested check owns its own subtree: stop there, so each span is
		// walked for one check only and the work stays linear in the spans.
		if _, nested := d.attrs[attrCheckName].(string); nested {
			continue
		}
		stack = append(stack, tree.children[spanKey(d)]...)
		w.visit(d)
	}
	c.Cached = w.cacheHit && !w.executed
	for d := range w.inputs {
		c.InputDigests = append(c.InputDigests, d)
	}
	sort.Strings(c.InputDigests)
	if len(c.InputDigests) > 0 {
		sum := sha256.Sum256([]byte(strings.Join(c.InputDigests, "\n")))
		c.InputKey = "sha256:" + hex.EncodeToString(sum[:])
	}
	sort.Slice(c.Processes, func(i, j int) bool {
		return strings.Join(c.Processes[i], "\x00") < strings.Join(c.Processes[j], "\x00")
	})
	sort.Slice(c.Tests, func(i, j int) bool {
		a, b := c.Tests[i], c.Tests[j]
		if a.Suite != b.Suite {
			return a.Suite < b.Suite
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Result < b.Result
	})
	return c
}
