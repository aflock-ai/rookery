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
	c := NewCounter(harness)
	c.Add(lines)
	return c.Usage()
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

// claudeResponse is one message's counts, as its last line held them.
type claudeResponse struct {
	Model  string `json:"model"`
	Tokens Tokens `json:"tokens"`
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
