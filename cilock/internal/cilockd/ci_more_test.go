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
	"strconv"
	"strings"
	"testing"
)

func callRaw(t *testing.T, addr, tool, rawArgs string) map[string]any {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + rawArgs + `}}`
	_, resp := mcpPost(t, addr, legacy(""), body)
	return result(t, resp)
}

// encoding/json matches member names without regard to case and keeps the
// last of a repeated key; neither may reach a handler.
func TestCIRequestsAcceptOnlyExactUniqueMembers(t *testing.T) {
	r := &recRunner{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), r), callerA)
	for name, raw := range map[string]string{
		"capital Argv":   `{"Argv":["go"]}`,
		"upper ARGV":     `{"ARGV":["go"]}`,
		"dup argv":       `{"argv":["true"],"argv":["go"]}`,
		"dup wait":       `{"argv":["go"],"wait_ms":0,"wait_ms":1}`,
		"capital Wait":   `{"argv":["go"],"Wait_MS":0}`,
		"null argv":      `{"argv":null}`,
		"array":          `["argv","go"]`,
		"dup env":        `{"argv":["go"],"env":{"CI":"1","CI":"2"}}`,
		"dup option":     `{"argv":["go"],"attestors":[{"name":"sarif","options":{"report":"a","report":"b"}}]}`,
		"dup attestor k": `{"argv":["go"],"attestors":[{"name":"git","name":"sarif"}]}`,
		"capital Name":   `{"argv":["go"],"attestors":[{"Name":"git"}]}`,
		"null option":    `{"argv":["go"],"attestors":[{"name":"sarif","options":{"report":null}}]}`,
		"nested option":  `{"argv":["go"],"attestors":[{"name":"sarif","options":{"report":{"a":"b"}}}]}`,
	} {
		if got := codeOf(t, callRaw(t, addr, toolCIRun, raw)); got != CodeCIRequestSchema {
			t.Errorf("%s: code %q, want %q", name, got, CodeCIRequestSchema)
		}
	}
	if got := codeOf(t, callRaw(t, addr, toolCIResult, `{"Run_ID":"x"}`)); got != CodeCIRequestSchema {
		t.Errorf("ci_result alias: code %q", got)
	}
	if r.count() != 0 {
		t.Fatalf("started %d runs", r.count())
	}
}

type flakyRunner struct {
	recRunner
	failing bool
}

func (f *flakyRunner) Poll(ctx context.Context, id string) (CIOutcome, bool, error) {
	if f.failing {
		return CIOutcome{}, false, errors.New("transient")
	}
	return f.recRunner.Poll(ctx, id)
}

func stateOf(t *testing.T, res map[string]any) string {
	t.Helper()
	s, _ := res["structuredContent"].(map[string]any)["state"].(string)
	return s
}

// A failed observation is not a verdict: the run stays live and keeps its slot.
func TestCIPollErrorKeepsTheRunLive(t *testing.T) {
	r := &flakyRunner{failing: true}
	ci := NewCITools(newFakeWorkspace(), r)
	ci.MaxLive = 1
	addr := serveCI(t, ci, callerA)
	id := callCI(t, addr, toolCIRun, unitReq())["structuredContent"].(map[string]any)["run_id"].(string)
	if st := stateOf(t, callCI(t, addr, toolCIResult, map[string]any{"run_id": id})); st != "running" {
		t.Fatalf("state %q after a failed poll, want running", st)
	}
	if got := codeOf(t, callCI(t, addr, toolCIRun, lintReq())); got != CodeCIBusy {
		t.Fatalf("the slot was freed by a failed poll: %q", got)
	}
	r.failing = false
	r.finish(id, CIOutcome{CommandStatus: "exited-0", TestsStatus: "passed"})
	if st := stateOf(t, callCI(t, addr, toolCIResult, map[string]any{"run_id": id})); st != "finished" {
		t.Fatalf("state %q after the poll recovered", st)
	}
}

// A job that finished since the last request is seen before the dedup key and
// the quota decide: the same step starts a fresh run, another step is not busy.
func TestCIReconcilesFinishedRunsBeforeDedupAndQuota(t *testing.T) {
	r := &recRunner{}
	ci := NewCITools(newFakeWorkspace(), r)
	ci.MaxLive = 1
	addr := serveCI(t, ci, callerA)
	first := callCI(t, addr, toolCIRun, unitReq())["structuredContent"].(map[string]any)["run_id"].(string)
	r.finish(first, CIOutcome{CommandStatus: "exited-0", TestsStatus: "passed"})
	second := callCI(t, addr, toolCIRun, lintReq())
	if second["isError"] == true {
		t.Fatalf("a finished run still held the only slot: %v", second)
	}
	r.finish(second["structuredContent"].(map[string]any)["run_id"].(string), CIOutcome{})
	if again := callCI(t, addr, toolCIRun, unitReq())["structuredContent"].(map[string]any)["run_id"]; again == first {
		t.Fatal("the finished run's id was returned for a new request")
	}
}

func TestCIRetainsBoundedFinishedRuns(t *testing.T) {
	r := &recRunner{}
	g := newFakeWorkspace()
	ci := NewCITools(g, r)
	ci.MaxLive = 1
	addr := serveCI(t, ci, callerA)
	big := make([]string, 5000)
	for i := range big {
		big[i] = strings.Repeat("y", 4000)
	}
	for i := 0; i < maxCIRetained+20; i++ {
		g.mu.Lock()
		g.ws.Commit = "commit" + strconv.Itoa(i)
		g.mu.Unlock()
		id := callCI(t, addr, toolCIRun, unitReq())["structuredContent"].(map[string]any)["run_id"].(string)
		r.finish(id, CIOutcome{CommandStatus: "exited-0", Log: big})
		callCI(t, addr, toolCIResult, map[string]any{"run_id": id})
	}
	ci.mu.Lock()
	defer ci.mu.Unlock()
	if len(ci.runs) > maxCIRetained {
		t.Fatalf("retained %d runs, cap %d", len(ci.runs), maxCIRetained)
	}
	for _, run := range ci.runs {
		if run.outcome != nil && (len(run.outcome.Log) > maxCILogLines || len(run.outcome.Log[0]) > maxCILogLine) {
			t.Fatalf("a retained run kept %d log lines of %d bytes", len(run.outcome.Log), len(run.outcome.Log[0]))
		}
	}
}

// A finished run keeps only what ci_result shows (#25802 item 2): its
// attestors and env are dropped, and the argv all finished runs keep together
// is bounded by bytes, not only by count. The table is filled past both caps
// with requests at every field's maximum.
func TestCIRetainedRunsAreBoundedByBytes(t *testing.T) {
	arg := strings.Repeat("a", maxCIArg)
	argv := make([]string, maxCIArgv)
	for i := range argv {
		argv[i] = arg
	}
	opts := map[string]string{}
	for i := 0; i < maxCIOptions; i++ {
		opts["o"+strconv.Itoa(i)] = arg
	}
	atts := make([]CIAttestor, maxCIAttestors)
	for i := range atts {
		atts[i] = CIAttestor{Name: "a" + strconv.Itoa(i), Options: opts}
	}
	env := map[string]string{}
	for i := 0; i < maxCIEnv; i++ {
		env["E"+strconv.Itoa(i)] = arg
	}
	ci := NewCITools(newFakeWorkspace(), &recRunner{})
	var last *ciRun
	for i := 0; i < maxCIRetained+20; i++ {
		id := "run" + strconv.Itoa(i)
		req := CIRequest{Argv: argv, Attestors: atts, Step: "unit", Env: env}
		last = &ciRun{id: id, owner: callerA.Key(), key: id, state: stateRunning, job: CIJob{RunID: id, Request: req}}
		ci.mu.Lock()
		ci.runs[id], ci.live[id] = last, id
		ci.liveN[callerA.Key()]++
		ci.end(last, "finished", &CIOutcome{})
		ci.mu.Unlock()
	}
	ci.mu.Lock()
	defer ci.mu.Unlock()
	if ci.runs[last.id] == nil {
		t.Fatal("the newest finished run was forgotten")
	}
	if len(ci.runs) > maxCIRetained || len(ci.finished) != len(ci.runs) {
		t.Fatalf("retained %d runs (%d listed finished), cap %d", len(ci.runs), len(ci.finished), maxCIRetained)
	}
	total := 0
	for id, r := range ci.runs {
		if r.job.Request.Attestors != nil || r.job.Request.Env != nil {
			t.Fatalf("finished run %s kept its attestors or env", id)
		}
		if len(r.job.Request.Argv) != maxCIArgv || r.job.Request.Step != "unit" {
			t.Fatalf("finished run %s lost what ci_result shows", id)
		}
		for _, a := range r.job.Request.Argv {
			total += len(a)
		}
	}
	if total > 8*maxCIArgv*maxCIArg {
		t.Fatalf("finished runs retain %d argv bytes, bound %d", total, 8*maxCIArgv*maxCIArg)
	}
}

func TestCIRunIsNotAdvertisedIdempotent(t *testing.T) {
	raw, err := ListToolsAsServed(Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: NewCITools(newFakeWorkspace(), &recRunner{})})
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Tools []struct {
			Name        string `json:"name"`
			Annotations struct {
				IdempotentHint bool `json:"idempotentHint"`
				ReadOnlyHint   bool `json:"readOnlyHint"`
			} `json:"annotations"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		if tool.Name == toolCIRun && (tool.Annotations.IdempotentHint || tool.Annotations.ReadOnlyHint) {
			t.Errorf("ci_run annotations %+v: a retry after completion starts a new job", tool.Annotations)
		}
	}
}
