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

type fakeWorkspace struct {
	mu    sync.Mutex
	ws    CICheckout
	err   error
	calls int
}

func (f *fakeWorkspace) Checkout(context.Context, mcptools.Caller) (CICheckout, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.ws, f.err
}

func newFakeWorkspace() *fakeWorkspace {
	return &fakeWorkspace{ws: CICheckout{Repo: "acme/api", Commit: "c0ffee", Workdir: "/srv/ws/acme-api", Clean: true}}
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
	if ci.Attestors == nil {
		ci.Attestors = anyAttestor
	}
	return serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: ci}, &caller)
}

// anyAttestor is a registry with every attestor and option, for the tests
// whose subject is not the registry (ci_registry_test.go is).
func anyAttestor(string, string) bool { return true }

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

func TestCIRunRefusesMalformedRequests(t *testing.T) {
	g, r := newFakeWorkspace(), &recRunner{}
	addr := serveCI(t, NewCITools(g, r), callerA)
	for name, args := range map[string]any{
		"no argv": map[string]any{}, "step only": map[string]any{"step": "unit"}, "null": nil, "array": []any{"go"}, "string": "go test",
		"string wait": with(unitReq(), "wait_ms", "10"),
	} {
		if got := codeOf(t, callCI(t, addr, toolCIRun, args)); got != CodeCIRequestSchema {
			t.Errorf("%s: code %q, want %q", name, got, CodeCIRequestSchema)
		}
	}
	if r.count() != 0 {
		t.Fatalf("a malformed request started %d runs", r.count())
	}
}

func TestCIRunRefusalsAreFailClosed(t *testing.T) {
	secret := "SECRET-TOKEN-IN-AN-ERROR"
	for name, tc := range map[string]struct {
		mut  func(*fakeWorkspace)
		code string
	}{
		"workspace unreadable": {func(g *fakeWorkspace) { g.err = errors.New(secret) }, CodeCIWorkspace},
		"not a checkout": {func(g *fakeWorkspace) {
			g.err = &CIError{Code: CodeCIWorkspace, Why: "the workspace is not a git checkout"}
		}, CodeCIWorkspace},
		"dirty tree": {func(g *fakeWorkspace) { g.ws.Clean = false }, CodeCITreeDirty},
	} {
		g, r := newFakeWorkspace(), &recRunner{}
		tc.mut(g)
		res := callCI(t, serveCI(t, NewCITools(g, r), callerA), toolCIRun, unitReq())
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
	if got := codeOf(t, callCI(t, serveCI(t, NewCITools(nil, &recRunner{}), callerA), toolCIRun, unitReq())); got != CodeCIWorkspace {
		t.Errorf("no workspace source: code %q", got)
	}
	g := newFakeWorkspace()
	if got := codeOf(t, callCI(t, serveCI(t, NewCITools(g, nil), callerA), toolCIRun, unitReq())); got != CodeCINoRunner {
		t.Errorf("no runner: code %q", got)
	}
	if got := codeOf(t, callCI(t, serveCI(t, NewCITools(g, &recRunner{err: errors.New(secret)}), callerA), toolCIRun, unitReq())); got != CodeCIStartFailed {
		t.Errorf("start failure: code %q", got)
	}
}

func TestCIRunIsIdempotentPerKey(t *testing.T) {
	g, r := newFakeWorkspace(), &recRunner{}
	ci := NewCITools(g, r)
	a, b := serveCI(t, ci, callerA), serveCI(t, ci, callerB)
	id := func(addr string) string {
		res := callCI(t, addr, toolCIRun, unitReq())
		return res["structuredContent"].(map[string]any)["run_id"].(string)
	}
	first := id(a)
	if again := id(a); again != first || r.count() != 1 {
		t.Fatalf("same caller, request and commit: id %q then %q, %d starts; want one run", first, again, r.count())
	}
	if other := id(b); other == first || r.count() != 2 {
		t.Fatalf("another caller shared run %q (%d starts)", first, r.count())
	}
	g.mu.Lock()
	g.ws.Commit = "c0ffee2" // a new commit
	g.mu.Unlock()
	if moved := id(a); moved == first {
		t.Fatalf("a run of the previous commit was reused after HEAD moved")
	}
}

func TestCIBusyCapsLiveRunsPerCaller(t *testing.T) {
	ci := NewCITools(newFakeWorkspace(), &recRunner{})
	ci.MaxLive = 1
	addr := serveCI(t, ci, callerA)
	if res := callCI(t, addr, toolCIRun, unitReq()); res["isError"] == true {
		t.Fatalf("first run refused: %v", res)
	}
	if got := codeOf(t, callCI(t, addr, toolCIRun, lintReq())); got != CodeCIBusy {
		t.Fatalf("second live run: code %q, want %q", got, CodeCIBusy)
	}
}

func TestCIResultIsScopedToItsCaller(t *testing.T) {
	ci := NewCITools(newFakeWorkspace(), &recRunner{})
	a, b := serveCI(t, ci, callerA), serveCI(t, ci, callerB)
	id := callCI(t, a, toolCIRun, unitReq())["structuredContent"].(map[string]any)["run_id"].(string)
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
	ci := NewCITools(newFakeWorkspace(), r)
	addr := serveCI(t, ci, callerA)
	id := callCI(t, addr, toolCIRun, unitReq())["structuredContent"].(map[string]any)["run_id"].(string)
	zero := 0
	var log []string
	for i := 0; i < 500; i++ {
		log = append(log, strings.Repeat("x", 2000))
	}
	r.finish(id, CIOutcome{CommandStatus: "exited-0", TestsStatus: "passed", ExitCode: &zero, Log: log, TotalLines: 9000,
		FailingTests: []CIFailingTest{{Name: "TestA", Message: "boom"}}, Evidence: []CIEvidence{{Gitoid: "g1", SignerID: "spiffe://t/tenant/1/agent/2"}}})
	res := callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "log_lines": 10})
	sc := res["structuredContent"].(map[string]any)
	if sc["state"] != "finished" || sc["command_status"] != "exited-0" || sc["tests_status"] != "passed" || sc["policy_verdict"] != nil {
		t.Fatalf("result %v: a finished run must report the command and tests apart and no policy verdict", sc)
	}
	lg := sc["log"].(map[string]any)
	lines := lg["lines"].([]any)
	if len(lines) != 10 || len(lines[0].(string)) > maxCILogLine || lg["truncated"] != true || lg["total_lines"].(float64) != 9000 {
		t.Fatalf("log not bounded: %d lines, first %d bytes, %v", len(lines), len(lines[0].(string)), lg["truncated"])
	}
	// A finished run frees its key: the same step starts a fresh run.
	if again := callCI(t, addr, toolCIRun, unitReq())["structuredContent"].(map[string]any)["run_id"]; again == id {
		t.Fatal("a finished run was returned for a new request")
	}
}

func TestCIToolsNeedAnEnrolledCallerAndAConfiguredSurface(t *testing.T) {
	cfg := Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(false), CI: NewCITools(newFakeWorkspace(), &recRunner{})}
	addr := serveWith(t, cfg, &callerA)
	if got := codeOf(t, callCI(t, addr, toolCIRun, unitReq())); got != CodeCallerUnregistered {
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

// No tool takes a signer, a key, a policy, a repository or a directory.
func TestCINoToolTakesASignerOrADirectory(t *testing.T) {
	raw, err := ListToolsAsServed(Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: NewCITools(newFakeWorkspace(), &recRunner{})})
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
	allowed := map[string]bool{"argv": true, "attestors": true, "step": true, "env": true, "wait_ms": true, "run_id": true, "log_lines": true}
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
