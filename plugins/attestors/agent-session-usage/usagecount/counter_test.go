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

package usagecount

import (
	"encoding/json"
	"reflect"
	"testing"
)

// corpora are windows whose count depends on lines on both sides of a split:
// a Claude message whose last line comes later, a Codex response id seen
// again, a running total that restarts or repeats, and a token_usage_record
// that turns the whole window to per-response after the running total was
// counted.
var corpora = map[string]struct {
	harness string
	lines   [][]byte
}{
	"claude": {HarnessClaudeCode, raws(
		`{"type":"user","message":{"content":"hi"}}`,
		`{"type":"assistant","message":{"id":"m1","model":"opus","usage":{"input_tokens":3,"output_tokens":1}}}`,
		`{"type":"assistant","message":{"model":"opus","usage":{"input_tokens":5,"output_tokens":2}}}`,
		`{"__cilock_redacted":true,"leaf":"00","reason":"owner"}`,
		`{"type":"assistant","message":{"id":"m2","model":"haiku","usage":{"output_tokens":-1}}}`,
		`{"type":"assistant","message":{"id":"m2","model":"haiku","usage":{"input_tokens":1,"output_tokens":9}}}`,
		`{"type":"assistant","message":{"id":"m1","model":"opus","usage":{"input_tokens":3,"output_tokens":40,"cache_read_input_tokens":100,"cache_creation_input_tokens":7}}}`,
		`{"type":"assistant","message":{"id":"m3","model":"opus","usage":{"input_tokens":0,"output_tokens":0}}}`,
		`not json`,
	)},
	"codex mixed": {HarnessCodex, raws(
		`{"type":"turn_context","payload":{"model":"gpt"}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":50,"output_tokens":5},"last_token_usage":{"input_tokens":50,"output_tokens":5}}}}`,
		`{"type":"token_usage_record","payload":{"response_id":"r1","model":"gpt","usage":{"input_tokens":100,"cached_input_tokens":60,"output_tokens":10}}}`,
		`{"type":"token_usage_record","payload":{"response_id":"r1","model":"gpt","usage":{"input_tokens":100,"cached_input_tokens":60,"output_tokens":10}}}`,
		`{"type":"token_usage_record","payload":{"response_id":"r2","model":"gpt","usage":{"input_tokens":1,"cached_input_tokens":2}}}`,
		`{"type":"token_usage_record","payload":{"model":"gpt-mini","usage":{"input_tokens":4,"output_tokens":1}}}`,
	)},
	"codex cumulative": {HarnessCodex, raws(
		`{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":50,"output_tokens":5},"last_token_usage":{"input_tokens":50,"output_tokens":5}}}}`,
		`{"type":"turn_context","payload":{"model":"gpt"}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":80,"output_tokens":9},"last_token_usage":{"input_tokens":30,"output_tokens":4}}}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":80,"output_tokens":9},"last_token_usage":{"input_tokens":30,"output_tokens":4}}}}`,
		`{"type":"turn_context","payload":{}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":1},"last_token_usage":{"input_tokens":10,"output_tokens":1}}}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":1.5},"last_token_usage":{"input_tokens":1}}}}`,
		`{"__cilock_redacted":true,"leaf":"00","reason":"owner"}`,
		`{"type":"turn_context","payload":{"model":"gpt-5"}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":20,"output_tokens":3},"last_token_usage":{"input_tokens":10,"output_tokens":2}}}}`,
	)},
}

// resumed counts lines in the windows cuts names, saving and restoring the
// counter's state at every cut as a checkpoint does.
func resumed(t *testing.T, harness string, lines [][]byte, cuts ...int) Usage {
	t.Helper()
	c := NewCounter(harness)
	from := 0
	for _, cut := range append(cuts, len(lines)) {
		c.Add(lines[from:cut])
		state, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if c, err = Resume(harness, state); err != nil {
			t.Fatal(err)
		}
		if c.Lines() != uint64(cut) {
			t.Fatalf("the counter read %d lines, want %d", c.Lines(), cut)
		}
		from = cut
	}
	return c.Usage()
}

// TestAResumedCountEqualsAFullRecount: for every corpus, a count resumed from
// saved state at any one cut, or at any two, equals Count over the whole
// window.
func TestAResumedCountEqualsAFullRecount(t *testing.T) {
	for name, c := range corpora {
		want := Count(c.harness, c.lines)
		if !want.Captured() {
			t.Fatalf("%s: the corpus counts nothing; the comparison would be vacuous", name)
		}
		n := len(c.lines)
		for i := 0; i <= n; i++ {
			if got := resumed(t, c.harness, c.lines, i); !reflect.DeepEqual(got, want) {
				t.Errorf("%s cut at %d: got %+v, want %+v", name, i, got, want)
			}
			for j := i; j <= n; j++ {
				if got := resumed(t, c.harness, c.lines, i, j); !reflect.DeepEqual(got, want) {
					t.Errorf("%s cut at %d and %d: got %+v, want %+v", name, i, j, got, want)
				}
			}
		}
	}
}

// TestTheMixedCodexWindowTurnsPerResponse pins that the mixed corpus is the
// case it is named for: before its first token_usage_record the window counts
// the running total, after it per response.
func TestTheMixedCodexWindowTurnsPerResponse(t *testing.T) {
	c := corpora["codex mixed"]
	if got := Count(c.harness, c.lines[:2]); got.Source != UsageCodexCumulative {
		t.Fatalf("prefix: %+v", got)
	}
	got := Count(c.harness, c.lines)
	if got.Source != UsageCodexResponse || got.Responses != 2 || got.Unreadable != 1 {
		t.Fatalf("whole: %+v", got)
	}
}

func TestResumeRefusesAnotherHarnessOrAForeignState(t *testing.T) {
	c := NewCounter(HarnessCodex)
	c.Add(corpora["codex mixed"].lines)
	state, _ := json.Marshal(c)
	if _, err := Resume(HarnessClaudeCode, state); err == nil {
		t.Error("a Codex state resumed as Claude Code")
	}
	for _, bad := range []string{`{"harness":"codex","extra":1}`, `{"harness":"codex","redacted":-1}`, `[]`, ``} {
		if _, err := Resume(HarnessCodex, []byte(bad)); err == nil {
			t.Errorf("resumed %q", bad)
		}
	}
	// Any harness but Codex is read as Claude Code, saved or not.
	if c, err := Resume("other", []byte(`{"harness":"claude-code"}`)); err != nil || c.Lines() != 0 {
		t.Errorf("an unnamed harness: %v", err)
	}
}
