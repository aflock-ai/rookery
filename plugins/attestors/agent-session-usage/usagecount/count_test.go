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
	"reflect"
	"testing"
)

// The full rule set is tested through its platform caller
// (judge-api/pkg/agentsession/timeline/usage_test.go, which delegates here);
// these pin the counter's own surface: one count per message, the three
// sources, and the redaction and unreadable counts.

func raws(lines ...string) [][]byte {
	out := make([][]byte, len(lines))
	for i, l := range lines {
		out[i] = []byte(l)
	}
	return out
}

func TestCountClaudeCountsEachMessageOnceLastLineWins(t *testing.T) {
	got := Count(HarnessClaudeCode, raws(
		`{"type":"assistant","message":{"id":"m1","model":"opus","usage":{"input_tokens":3,"output_tokens":1}}}`,
		`{"type":"assistant","message":{"id":"m1","model":"opus","usage":{"input_tokens":3,"output_tokens":40,"cache_read_input_tokens":100,"cache_creation_input_tokens":7}}}`,
		`{"__cilock_redacted":true,"leaf":"00","reason":"owner"}`,
		`{"type":"assistant","message":{"id":"m2","model":"opus","usage":{"output_tokens":-1}}}`,
	))
	want := Usage{ByModel: map[string]Tokens{"opus": {Input: 3, Output: 40, CacheRead: 100, CacheWrite: 7}},
		Responses: 1, Redacted: 1, Unreadable: 1, Source: UsageClaudeMessage}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestCountCodexSources(t *testing.T) {
	rec := `{"type":"token_usage_record","payload":{"response_id":"r1","model":"gpt","usage":{"input_tokens":100,"cached_input_tokens":60,"output_tokens":10}}}`
	if got := Count(HarnessCodex, raws(rec, rec)); got.Source != UsageCodexResponse || got.Responses != 1 ||
		got.ByModel["gpt"] != (Tokens{Input: 40, Output: 10, CacheRead: 60}) {
		t.Fatalf("records: %+v", got)
	}
	got := Count(HarnessCodex, raws(
		`{"type":"turn_context","payload":{"model":"gpt"}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":50,"output_tokens":5},"last_token_usage":{"input_tokens":50,"output_tokens":5}}}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":80,"output_tokens":9},"last_token_usage":{"input_tokens":30,"output_tokens":4}}}}`,
	))
	if got.Source != UsageCodexCumulative || got.Responses != 2 || got.ByModel["gpt"] != (Tokens{Input: 80, Output: 9}) {
		t.Fatalf("cumulative: %+v", got)
	}
}

func TestCountNoUsageIsNotZero(t *testing.T) {
	if got := Count(HarnessClaudeCode, raws(`{"type":"user","message":{"content":"hi"}}`)); got.ByModel != nil || got.Source != "" {
		t.Fatalf("got %+v", got)
	}
}
