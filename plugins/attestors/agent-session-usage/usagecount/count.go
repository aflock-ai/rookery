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

// Package usagecount counts the model token usage of a window of coding-agent
// transcript records (docs/design/planned/pushgate-compute/tokens.md, section
// (a) and decision 4). It is the one counter: cilock signs its numbers in
// agent-session-usage and the platform's reparse calls it, so the two cannot
// disagree (tokens-signed.md, decision 3). It registers nothing, so a reader
// that only counts links no attestor.
package usagecount

import (
	"bytes"
	"encoding/json"
)

// Harnesses whose transcripts Count reads differently; any other harness is
// read as Claude Code.
const (
	HarnessClaudeCode = "claude-code"
	HarnessCodex      = "codex"

	claudeAssistant = "assistant"
)

// Usage sources: where a window's numbers came from.
const (
	UsageClaudeMessage   = "claude-message"   // assistant message.usage, one per message id
	UsageCodexResponse   = "codex-response"   // token_usage_record, one per response id
	UsageCodexCumulative = "codex-cumulative" // the rises of token_count's running total
)

// Tokens are one model's counts. The four never overlap: Input is uncached
// input, CacheRead the cached part, CacheWrite what was written to the cache.
type Tokens struct {
	Input      int64 `json:"input"`
	Output     int64 `json:"output"`
	CacheRead  int64 `json:"cacheRead"`
	CacheWrite int64 `json:"cacheWrite"`
}

func (t Tokens) add(o Tokens) Tokens {
	return Tokens{t.Input + o.Input, t.Output + o.Output, t.CacheRead + o.CacheRead, t.CacheWrite + o.CacheWrite}
}

func (t Tokens) zero() bool { return t == Tokens{} }

// Usage is a window's token usage. ByModel is nil when the window holds no
// usage, which is "not captured", never zero. Redacted counts redaction
// markers (their usage is gone, so a total is a floor); Unreadable counts
// usage records with a number that is not a non-negative integer.
type Usage struct {
	ByModel    map[string]Tokens
	Responses  int
	Redacted   int
	Unreadable int
	Source     string
}

// Captured reports that the window held usage.
func (u Usage) Captured() bool { return len(u.ByModel) > 0 }

func (u *Usage) count(model string, t Tokens) {
	if t.zero() {
		return
	}
	if u.ByModel == nil {
		u.ByModel = map[string]Tokens{}
	}
	u.ByModel[model] = u.ByModel[model].add(t)
	u.Responses++
}

// Count reads the usage of lines, the raw records of one window of one
// session, in log order.
func Count(harness string, lines [][]byte) Usage {
	if harness == HarnessCodex {
		return codexUsage(lines)
	}
	return claudeUsage(lines)
}

// maxCount bounds one usage number, well under 2^53 so a sum over the record
// bound stays exact in JavaScript.
const maxCount = 1 << 40

// count decodes one usage number: absent is 0; anything but an integer in
// [0, maxCount] is not ok.
func count(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, true
	}
	var n int64
	if bytes.ContainsAny(raw, ".eE") || json.Unmarshal(raw, &n) != nil || n < 0 || n > maxCount {
		return 0, false
	}
	return n, true
}

func counts(raws ...json.RawMessage) ([]int64, bool) {
	out := make([]int64, len(raws))
	for i, r := range raws {
		n, ok := count(r)
		if !ok {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// ModelName keeps a model as written when it is 1-128 printable ASCII bytes
// without markup; anything else is "unknown".
func ModelName(s string) string {
	if s == "" || len(s) > 128 || s == "<synthetic>" {
		return "unknown"
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'' {
			return "unknown"
		}
	}
	return s
}

func redacted(raw []byte) bool {
	if !bytes.Contains(raw, []byte(`"__cilock_redacted"`)) {
		return false
	}
	var m struct {
		Redacted bool `json:"__cilock_redacted"`
	}
	return json.Unmarshal(raw, &m) == nil && m.Redacted
}

type claudeUsageRecord struct {
	Type    string `json:"type"`
	Message struct {
		ID    string `json:"id"`
		Model string `json:"model"`
		Usage *struct {
			Input      json.RawMessage `json:"input_tokens"`
			Output     json.RawMessage `json:"output_tokens"`
			CacheRead  json.RawMessage `json:"cache_read_input_tokens"`
			CacheWrite json.RawMessage `json:"cache_creation_input_tokens"`
		} `json:"usage"`
	} `json:"message"`
}

type claudeResponse struct {
	model  string
	tokens Tokens
}

// claudeUsage counts each assistant message once: Claude Code writes one line
// per content block with the message's usage repeated, and the last line of
// a message holds its final counts. A line with no message id counts alone.
func claudeUsage(lines [][]byte) Usage {
	var u Usage
	var order []string
	byID := map[string]claudeResponse{}
	var loose []claudeResponse
	for _, l := range lines {
		if redacted(l) {
			u.Redacted++
			continue
		}
		var r claudeUsageRecord
		if json.Unmarshal(l, &r) != nil || r.Type != claudeAssistant || r.Message.Usage == nil {
			continue
		}
		m := r.Message.Usage
		n, ok := counts(m.Input, m.Output, m.CacheRead, m.CacheWrite)
		if !ok {
			u.Unreadable++
			continue
		}
		resp := claudeResponse{ModelName(r.Message.Model), Tokens{n[0], n[1], n[2], n[3]}}
		if r.Message.ID == "" {
			loose = append(loose, resp)
			continue
		}
		if _, seen := byID[r.Message.ID]; !seen {
			order = append(order, r.Message.ID)
		}
		byID[r.Message.ID] = resp
	}
	for _, id := range order {
		u.count(byID[id].model, byID[id].tokens)
	}
	for _, r := range loose {
		u.count(r.model, r.tokens)
	}
	if u.Captured() {
		u.Source = UsageClaudeMessage
	}
	return u
}

type codexCounts struct {
	Input      json.RawMessage `json:"input_tokens"`
	Cached     json.RawMessage `json:"cached_input_tokens"`
	CacheWrite json.RawMessage `json:"cache_write_input_tokens"`
	Output     json.RawMessage `json:"output_tokens"`
}

// tokens converts Codex's counts, whose input includes the cached part.
func (c *codexCounts) tokens() (Tokens, bool) {
	if c == nil {
		return Tokens{}, false
	}
	n, ok := counts(c.Input, c.Cached, c.CacheWrite, c.Output)
	if !ok || n[1] > n[0] {
		return Tokens{}, false
	}
	return Tokens{Input: n[0] - n[1], Output: n[3], CacheRead: n[1], CacheWrite: n[2]}, true
}

type codexUsageRecord struct {
	Type    string `json:"type"`
	Payload struct {
		Type       string       `json:"type"`
		ResponseID string       `json:"response_id"`
		Model      string       `json:"model"`
		Usage      *codexCounts `json:"usage"`
		Info       *struct {
			Total *codexCounts `json:"total_token_usage"`
			Last  *codexCounts `json:"last_token_usage"`
		} `json:"info"`
	} `json:"payload"`
}

// codexUsage counts token_usage_record per response id when the window
// holds any, else the rises of token_count's running total.
func codexUsage(lines [][]byte) Usage {
	var u Usage
	var recs []codexUsageRecord
	perResponse := false
	for _, l := range lines {
		if redacted(l) {
			u.Redacted++
			continue
		}
		var r codexUsageRecord
		if json.Unmarshal(l, &r) != nil {
			continue
		}
		switch {
		case r.Type == "token_usage_record":
			perResponse = true
		case r.Type == "turn_context", r.Type == "event_msg" && r.Payload.Type == "token_count" && r.Payload.Info != nil:
		default:
			continue
		}
		recs = append(recs, r)
	}
	if perResponse {
		codexResponses(&u, recs)
	} else {
		codexCumulative(&u, recs)
	}
	return u
}

func codexResponses(u *Usage, recs []codexUsageRecord) {
	seen := map[string]bool{}
	for _, r := range recs {
		if r.Type != "token_usage_record" {
			continue
		}
		t, ok := r.Payload.Usage.tokens()
		if !ok {
			u.Unreadable++
			continue
		}
		if r.Payload.ResponseID != "" {
			if seen[r.Payload.ResponseID] {
				continue
			}
			seen[r.Payload.ResponseID] = true
		}
		u.count(ModelName(r.Payload.Model), t)
	}
	if u.Captured() {
		u.Source = UsageCodexResponse
	}
}

func codexCumulative(u *Usage, recs []codexUsageRecord) {
	model := ""
	var prev *Tokens
	for _, r := range recs {
		if r.Type == "turn_context" {
			// A turn that names no model keeps the session's model.
			if r.Payload.Model != "" {
				model = r.Payload.Model
			}
			continue
		}
		total, okT := r.Payload.Info.Total.tokens()
		last, okL := r.Payload.Info.Last.tokens()
		if !okT || !okL {
			u.Unreadable++
			continue
		}
		var add Tokens
		switch {
		case prev == nil:
			add = last
		case total == *prev:
			continue // the same total again: no new response
		default:
			add = Tokens{total.Input - prev.Input, total.Output - prev.Output, total.CacheRead - prev.CacheRead, total.CacheWrite - prev.CacheWrite}
			if add.Input < 0 || add.Output < 0 || add.CacheRead < 0 || add.CacheWrite < 0 {
				add = last // the running total restarted
			}
		}
		prev = &total
		u.count(ModelName(model), add)
	}
	if u.Captured() {
		u.Source = UsageCodexCumulative
	}
}
