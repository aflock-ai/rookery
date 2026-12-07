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

package cilockd

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

var ciRelease = CIRelease{Gitoid: "gitoid-1", Digest: "sha256:aa", ReleaseID: "r1"}

type fakeGate struct {
	mu    sync.Mutex
	gate  CIGate
	err   error
	calls int
}

func (f *fakeGate) Gate(context.Context, mcptools.Caller) (CIGate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.gate, f.err
}

func newFakeGate() *fakeGate {
	return &fakeGate{gate: CIGate{Repo: "acme/api", Commit: "c0ffee", Clean: true, Release: ciRelease, Steps: []CIStep{
		{Name: "unit", Argv: []string{"go", "test", "./..."}, Attestors: []string{"git", "command-run"}},
		{Name: "lint", Argv: []string{"golangci-lint", "run"}, Attestors: []string{"git", "command-run"}},
		{Name: "vet", NotRunnable: &CIReason{Code: "pin-not-exact", Why: "the rego accepts a second command"}},
	}}}
}

type recRunner struct {
	mu      sync.Mutex
	started []CIJob
	out     map[string]CIOutcome
	done    map[string]bool
	err     error
}

func (r *recRunner) Start(_ context.Context, j CIJob) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.started = append(r.started, j)
	return nil
}

func (r *recRunner) Poll(_ context.Context, id string) (CIOutcome, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.out[id], r.done[id], nil
}

func (r *recRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.started)
}

func (r *recRunner) finish(id string, o CIOutcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.out == nil {
		r.out, r.done = map[string]CIOutcome{}, map[string]bool{}
	}
	r.out[id], r.done[id] = o, true
}

var callerA = mcptools.Caller{OS: "linux", UID: "1000", Username: "alice", VerifiedBy: mcptools.VerifiedBySockDiag, Cookie: "1"}
var callerB = mcptools.Caller{OS: "linux", UID: "1001", Username: "bob", VerifiedBy: mcptools.VerifiedBySockDiag, Cookie: "2"}

func serveCI(t *testing.T, ci *CITools, caller Caller) string {
	t.Helper()
	return serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: ci}, &caller)
}

func callCI(t *testing.T, addr, tool string, args any) map[string]any {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	_, resp := mcpPost(t, addr, legacy(""), string(body))
	return result(t, resp)
}

func refusalOf(t *testing.T, res map[string]any) map[string]any {
	t.Helper()
	if res["isError"] != true {
		t.Fatalf("want a refusal, got %v", res)
	}
	sc, _ := res["structuredContent"].(map[string]any)
	return sc
}

func codeOf(t *testing.T, res map[string]any) string {
	t.Helper()
	c, _ := refusalOf(t, res)["code"].(string)
	return c
}

func TestCIRunRefusesEveryFieldButStep(t *testing.T) {
	g, r := newFakeGate(), &recRunner{}
	addr := serveCI(t, NewCITools(g, r), callerA)
	for _, extra := range []string{"argv", "command", "cmd", "cwd", "workdir", "env", "attestors", "signer", "key", "repo", "policy", "commit", "tree", "step_argv", "Step", "STEP2"} {
		res := callCI(t, addr, toolCIRun, map[string]any{"step": "unit", extra: []string{"/bin/sh", "-c", "id"}})
		if got := codeOf(t, res); got != CodeCIRequestSchema {
			t.Errorf("extra field %q: code %q, want %q", extra, got, CodeCIRequestSchema)
		}
	}
	if g.calls != 0 || r.count() != 0 {
		t.Fatalf("a refused request read the gate %d times and started %d runs; it must do neither", g.calls, r.count())
	}
}

func TestCIRunRefusesMalformedRequests(t *testing.T) {
	g, r := newFakeGate(), &recRunner{}
	addr := serveCI(t, NewCITools(g, r), callerA)
	long := strings.Repeat("a", maxCIStepName+1)
	for name, args := range map[string]any{
		"no step": map[string]any{}, "null": nil, "array": []any{"unit"}, "string": "unit",
		"empty step": map[string]any{"step": ""}, "number step": map[string]any{"step": 7}, "array step": map[string]any{"step": []string{"unit"}},
		"long step": map[string]any{"step": long}, "nul": map[string]any{"step": "un\x00it"},
		"negative wait": map[string]any{"step": "unit", "wait_ms": -1}, "huge wait": map[string]any{"step": "unit", "wait_ms": maxCIWaitMS + 1},
		"string wait": map[string]any{"step": "unit", "wait_ms": "10"}, "float wait": map[string]any{"step": "unit", "wait_ms": 1.5},
	} {
		if got := codeOf(t, callCI(t, addr, toolCIRun, args)); got != CodeCIRequestSchema {
			t.Errorf("%s: code %q, want %q", name, got, CodeCIRequestSchema)
		}
	}
	if r.count() != 0 {
		t.Fatalf("a malformed request started %d runs", r.count())
	}
}

func TestCIRunRefusesUnknownStep(t *testing.T) {
	g, r := newFakeGate(), &recRunner{}
	addr := serveCI(t, NewCITools(g, r), callerA)
	for _, name := range []string{"UNIT", "unit ", " unit", "../unit", "unit/../lint", "uni", "units", "./unit", "go test ./..."} {
		if got := codeOf(t, callCI(t, addr, toolCIRun, map[string]any{"step": name})); got != CodeCIStepUnknown {
			t.Errorf("step %q: code %q, want %q", name, got, CodeCIStepUnknown)
		}
	}
	if r.count() != 0 {
		t.Fatalf("an unknown step started %d runs", r.count())
	}
}

func TestCIRunRunsThePolicysArgvAndNothingElse(t *testing.T) {
	g, r := newFakeGate(), &recRunner{}
	addr := serveCI(t, NewCITools(g, r), callerA)
	res := callCI(t, addr, toolCIRun, map[string]any{"step": "unit"})
	if res["isError"] == true {
		t.Fatalf("refused: %v", res)
	}
	if r.count() != 1 {
		t.Fatalf("started %d runs, want 1", r.count())
	}
	job := r.started[0]
	if !reflect.DeepEqual(job.Step.Argv, []string{"go", "test", "./..."}) || !reflect.DeepEqual(job.Step.Attestors, []string{"git", "command-run"}) {
		t.Errorf("job step %+v is not the policy's", job.Step)
	}
	if job.Caller.UID != "1000" || job.Release != ciRelease || job.Repo != "acme/api" || job.Commit != "c0ffee" {
		t.Errorf("job %+v does not carry the verified caller, release, repo and commit", job)
	}
	sc := res["structuredContent"].(map[string]any)
	if sc["argv_source"] != "assigned-policy" || sc["policy_verdict"] != "not-evaluated" || sc["state"] != "running" {
		t.Errorf("result %v", sc)
	}
}

func TestCIRunRefusalsAreFailClosed(t *testing.T) {
	secret := "SECRET-TOKEN-IN-AN-ERROR"
	for name, tc := range map[string]struct {
		mut  func(*fakeGate)
		code string
	}{
		"gate unreadable": {func(g *fakeGate) { g.err = errors.New(secret) }, CodeCIGateUnreadable},
		"no gate assigned": {func(g *fakeGate) {
			g.err = &CIError{Code: CodeCINoGate, Why: "no policy is assigned to this repository"}
		}, CodeCINoGate},
		"policy unverified": {func(g *fakeGate) { g.err = &CIError{Code: CodeCIPolicyUnverified, Why: "digest differs"} }, CodeCIPolicyUnverified},
		"not runnable":      {func(g *fakeGate) {}, CodeCIStepNotRunnable},
		"dirty tree":        {func(g *fakeGate) { g.gate.Clean = false }, CodeCITreeDirty},
	} {
		g, r := newFakeGate(), &recRunner{}
		tc.mut(g)
		step := "unit"
		if name == "not runnable" {
			step = "vet"
		}
		res := callCI(t, serveCI(t, NewCITools(g, r), callerA), toolCIRun, map[string]any{"step": step})
		if got := codeOf(t, res); got != tc.code {
			t.Errorf("%s: code %q, want %q", name, got, tc.code)
		}
		if b, _ := json.Marshal(res); strings.Contains(string(b), secret) {
			t.Errorf("%s: the error text reached the agent: %s", name, b)
		}
		if r.count() != 0 {
			t.Errorf("%s: started %d runs", name, r.count())
		}
	}
	g := newFakeGate()
	if got := codeOf(t, callCI(t, serveCI(t, NewCITools(g, nil), callerA), toolCIRun, map[string]any{"step": "unit"})); got != CodeCINoRunner {
		t.Errorf("no runner: code %q", got)
	}
	if got := codeOf(t, callCI(t, serveCI(t, NewCITools(g, &recRunner{err: errors.New(secret)}), callerA), toolCIRun, map[string]any{"step": "unit"})); got != CodeCIStartFailed {
		t.Errorf("start failure: code %q", got)
	}
}

func TestCIRunIsIdempotentPerKey(t *testing.T) {
	g, r := newFakeGate(), &recRunner{}
	ci := NewCITools(g, r)
	a, b := serveCI(t, ci, callerA), serveCI(t, ci, callerB)
	id := func(addr, step string) string {
		res := callCI(t, addr, toolCIRun, map[string]any{"step": step})
		return res["structuredContent"].(map[string]any)["run_id"].(string)
	}
	first := id(a, "unit")
	if again := id(a, "unit"); again != first || r.count() != 1 {
		t.Fatalf("same caller, step, commit and release: id %q then %q, %d starts; want one run", first, again, r.count())
	}
	if other := id(b, "unit"); other == first || r.count() != 2 {
		t.Fatalf("another caller shared run %q (%d starts)", first, r.count())
	}
	g.gate.Release.Gitoid = "gitoid-2" // the policy was reassigned
	if reassigned := id(a, "unit"); reassigned == first {
		t.Fatalf("a run of the previous release was reused after reassignment")
	}
}

func TestCIBusyCapsLiveRunsPerCaller(t *testing.T) {
	ci := NewCITools(newFakeGate(), &recRunner{})
	ci.MaxLive = 1
	addr := serveCI(t, ci, callerA)
	if res := callCI(t, addr, toolCIRun, map[string]any{"step": "unit"}); res["isError"] == true {
		t.Fatalf("first run refused: %v", res)
	}
	if got := codeOf(t, callCI(t, addr, toolCIRun, map[string]any{"step": "lint"})); got != CodeCIBusy {
		t.Fatalf("second live run: code %q, want %q", got, CodeCIBusy)
	}
}

func TestCIResultIsScopedToItsCaller(t *testing.T) {
	ci := NewCITools(newFakeGate(), &recRunner{})
	a, b := serveCI(t, ci, callerA), serveCI(t, ci, callerB)
	id := callCI(t, a, toolCIRun, map[string]any{"step": "unit"})["structuredContent"].(map[string]any)["run_id"].(string)
	foreign := refusalOf(t, callCI(t, b, toolCIResult, map[string]any{"run_id": id}))
	missing := refusalOf(t, callCI(t, b, toolCIResult, map[string]any{"run_id": "ffffffffffffffffffffffffffffffff"}))
	if foreign["code"] != CodeCIRunUnknown || !reflect.DeepEqual(foreign, missing) {
		t.Fatalf("another caller's run answers %v, a missing one %v; they must be identical", foreign, missing)
	}
	if res := callCI(t, a, toolCIResult, map[string]any{"run_id": id}); res["isError"] == true {
		t.Fatalf("the owner was refused: %v", res)
	}
}

func TestCIResultIsStructuredAndBounded(t *testing.T) {
	r := &recRunner{}
	ci := NewCITools(newFakeGate(), r)
	addr := serveCI(t, ci, callerA)
	id := callCI(t, addr, toolCIRun, map[string]any{"step": "unit"})["structuredContent"].(map[string]any)["run_id"].(string)
	zero := 0
	var log []string
	for i := 0; i < 500; i++ {
		log = append(log, strings.Repeat("x", 2000))
	}
	r.finish(id, CIOutcome{CommandStatus: "exited-0", TestsStatus: "passed", ExitCode: &zero, Log: log, TotalLines: 9000,
		FailingTests: []CIFailingTest{{Name: "TestA", Message: "boom"}}, Evidence: []CIEvidence{{Gitoid: "g1", SignerID: "spiffe://t/tenant/1/agent/2"}}})
	res := callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "log_lines": 10})
	sc := res["structuredContent"].(map[string]any)
	if sc["state"] != "finished" || sc["command_status"] != "exited-0" || sc["tests_status"] != "passed" || sc["policy_verdict"] != "not-evaluated" {
		t.Fatalf("result %v: a finished run must report the command and tests apart and no policy verdict", sc)
	}
	lg := sc["log"].(map[string]any)
	lines := lg["lines"].([]any)
	if len(lines) != 10 || len(lines[0].(string)) > maxCILogLine || lg["truncated"] != true || lg["total_lines"].(float64) != 9000 {
		t.Fatalf("log not bounded: %d lines, first %d bytes, %v", len(lines), len(lines[0].(string)), lg["truncated"])
	}
	// A finished run frees its key: the same step starts a fresh run.
	if again := callCI(t, addr, toolCIRun, map[string]any{"step": "unit"})["structuredContent"].(map[string]any)["run_id"]; again == id {
		t.Fatal("a finished run was returned for a new request")
	}
}

func TestCIStepsListsTheVerifiedReleaseOnly(t *testing.T) {
	addr := serveCI(t, NewCITools(newFakeGate(), &recRunner{}), callerA)
	sc := callCI(t, addr, toolCISteps, map[string]any{})["structuredContent"].(map[string]any)
	steps := sc["steps"].([]any)
	if len(steps) != 3 || sc["argv_source"] != "assigned-policy" {
		t.Fatalf("steps %v", sc)
	}
	vet := steps[2].(map[string]any)
	if vet["runnable"] != false || vet["refusal"] != "pin-not-exact" || vet["argv"] != nil {
		t.Errorf("a step the resolver refused must show no argv: %v", vet)
	}
	if got := codeOf(t, callCI(t, addr, toolCISteps, map[string]any{"step": "unit"})); got != CodeCIRequestSchema {
		t.Errorf("ci_steps took an argument: %q", got)
	}
}

func TestCIToolsNeedAnEnrolledCallerAndAConfiguredSurface(t *testing.T) {
	cfg := Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(false), CI: NewCITools(newFakeGate(), &recRunner{})}
	addr := serveWith(t, cfg, &callerA)
	if got := codeOf(t, callCI(t, addr, toolCIRun, map[string]any{"step": "unit"})); got != CodeCallerUnregistered {
		t.Errorf("an unenrolled caller got %q", got)
	}
	for _, c := range []Config{{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true)}, cfg} {
		raw, err := ListToolsAsServed(c)
		if err != nil {
			t.Fatal(err)
		}
		has := strings.Contains(string(raw), toolCIRun)
		if has != (c.CI != nil) {
			t.Errorf("CI set %v but ci_run listed %v", c.CI != nil, has)
		}
	}
}

func TestCINoToolTakesBytesToSignOrACommand(t *testing.T) {
	raw, err := ListToolsAsServed(Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: NewCITools(newFakeGate(), &recRunner{})})
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Tools []struct {
			Name        string `json:"name"`
			InputSchema struct {
				Properties           map[string]json.RawMessage `json:"properties"`
				AdditionalProperties *bool                      `json:"additionalProperties"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"step": true, "wait_ms": true, "run_id": true, "log_lines": true}
	seen := 0
	for _, tool := range list.Tools {
		if !isCITool(tool.Name) {
			continue
		}
		seen++
		if tool.InputSchema.AdditionalProperties == nil || *tool.InputSchema.AdditionalProperties {
			t.Errorf("%s accepts undeclared properties", tool.Name)
		}
		for p := range tool.InputSchema.Properties {
			if !allowed[p] {
				t.Errorf("%s declares %q", tool.Name, p)
			}
		}
	}
	if seen != len(CIToolNames) {
		t.Fatalf("saw %d ci tools, want %d", seen, len(CIToolNames))
	}
}
