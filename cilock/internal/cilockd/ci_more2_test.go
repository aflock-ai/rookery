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
	"strings"
	"testing"
	"time"
)

func TestCIRefusesNullMembers(t *testing.T) {
	addr := serveCI(t, NewCITools(newFakeWorkspace(), &recRunner{}), callerA)
	for _, raw := range []string{`{"argv":["go"],"wait_ms":null}`, `{"argv":null}`, `{"argv":["go"],"step":null}`, `{"argv":["go"],"env":null}`, `{"argv":["go"],"attestors":null}`} {
		if got := codeOf(t, callRaw(t, addr, toolCIRun, raw)); got != CodeCIRequestSchema {
			t.Errorf("ci_run %s: code %q", raw, got)
		}
	}
	for _, raw := range []string{`{"run_id":"x","wait_ms":null}`, `{"run_id":"x","log_lines":null}`} {
		if got := codeOf(t, callRaw(t, addr, toolCIResult, raw)); got != CodeCIRequestSchema {
			t.Errorf("ci_result %s: code %q", raw, got)
		}
	}
}

func TestCIKeepsTheTrueLogTotal(t *testing.T) {
	r := &recRunner{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), r), callerA)
	id := callCI(t, addr, toolCIRun, unitReq())["structuredContent"].(map[string]any)["run_id"].(string)
	log := make([]string, 500)
	for i := range log {
		log[i] = "line"
	}
	r.finish(id, CIOutcome{CommandStatus: "exited-0", Log: log}) // TotalLines left at zero
	lg := callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "log_lines": maxCILogLines})["structuredContent"].(map[string]any)["log"].(map[string]any)
	if lg["total_lines"].(float64) != 500 || lg["truncated"] != true {
		t.Fatalf("log %v: the 500 lines the runner produced must be reported as the total, and the excerpt as truncated", lg)
	}
}

// slowStart blocks Start until released.
type slowStart struct {
	recRunner
	entered chan struct{}
	release chan struct{}
}

func (s *slowStart) Start(ctx context.Context, j CIJob) error {
	close(s.entered)
	<-s.release
	return s.recRunner.Start(ctx, j)
}

// One caller's slow backend start must not hold the lock the other callers'
// reads need.
func TestCISlowStartDoesNotBlockOtherCallers(t *testing.T) {
	r := &slowStart{entered: make(chan struct{}), release: make(chan struct{})}
	ci := NewCITools(newFakeWorkspace(), r)
	a, b := serveCI(t, ci, callerA), serveCI(t, ci, callerB)
	done := make(chan struct{})
	go func() {
		defer close(done)
		callCI(t, a, toolCIRun, unitReq())
	}()
	<-r.entered
	read := make(chan struct{})
	go func() {
		defer close(read)
		callCI(t, b, toolCIResult, map[string]any{"run_id": strings.Repeat("0", 32)})
	}()
	select {
	case <-read:
	case <-time.After(5 * time.Second):
		t.Fatal("a read by another caller waited on a slow Runner.Start")
	}
	close(r.release)
	<-done
}
