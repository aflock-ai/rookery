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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Counter is Count fed in order, a window at a time: after any sequence of
// Adds its Usage is Count over every line added, so a caller that keeps its
// state (MarshalJSON, Resume) counts a growing log by reading only the lines
// added since. It keeps what a later line can still change: each Claude
// message's last counts by id, each Codex response id seen, and both Codex
// sources, since one token_usage_record anywhere in the window chooses
// responses over the running total for the whole window.
type Counter struct {
	s counterState
}

// counterState is a Counter's JSON form.
type counterState struct {
	Harness  string `json:"harness"`
	Lines    uint64 `json:"lines"`
	Redacted int    `json:"redacted"`

	// Claude Code: each message's last line by id, and the lines with no id.
	Messages         map[string]claudeResponse `json:"messages,omitempty"`
	Loose            tally                     `json:"loose"`
	ClaudeUnreadable int                       `json:"claudeUnreadable"`

	// Codex: token_usage_record per response id, and the running total.
	PerResponse    bool            `json:"perResponse"`
	Seen           map[string]bool `json:"seen,omitempty"`
	Resp           tally           `json:"resp"`
	RespUnreadable int             `json:"respUnreadable"`
	Model          string          `json:"model"`
	Prev           *Tokens         `json:"prev,omitempty"`
	Cum            tally           `json:"cum"`
	CumUnreadable  int             `json:"cumUnreadable"`
}

// tally is per-model sums and the responses that added to them.
type tally struct {
	ByModel   map[string]Tokens `json:"byModel,omitempty"`
	Responses int               `json:"responses"`
}

// count adds one response, as Usage.count does: a response with no tokens
// adds nothing.
func (t *tally) count(model string, tok Tokens) {
	if tok.zero() {
		return
	}
	if t.ByModel == nil {
		t.ByModel = map[string]Tokens{}
	}
	t.ByModel[model] = t.ByModel[model].add(tok)
	t.Responses++
}

func (t tally) into(u *Usage) {
	for m, tok := range t.ByModel {
		if u.ByModel == nil {
			u.ByModel = map[string]Tokens{}
		}
		u.ByModel[m] = u.ByModel[m].add(tok)
	}
	u.Responses += t.Responses
}

// NewCounter counts harness's records from the start of a window.
func NewCounter(harness string) *Counter {
	if harness != HarnessCodex {
		harness = HarnessClaudeCode
	}
	return &Counter{s: counterState{Harness: harness}}
}

// Lines is how many lines the counter has read.
func (c *Counter) Lines() uint64 { return c.s.Lines }

// MarshalJSON is the counter's state, for Resume.
func (c *Counter) MarshalJSON() ([]byte, error) { return json.Marshal(c.s) }

// Resume restores a counter of harness from MarshalJSON's state; state of
// another harness, or that is not a counter's, is refused.
func Resume(harness string, state []byte) (*Counter, error) {
	want := NewCounter(harness).s.Harness
	var s counterState
	dec := json.NewDecoder(bytes.NewReader(state))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("usage counter state: %w", err)
	}
	if s.Harness != want {
		return nil, fmt.Errorf("usage counter state is %q's, not %q's", s.Harness, want)
	}
	if s.Redacted < 0 || s.ClaudeUnreadable < 0 || s.RespUnreadable < 0 || s.CumUnreadable < 0 || s.Loose.Responses < 0 ||
		s.Resp.Responses < 0 || s.Cum.Responses < 0 {
		return nil, errors.New("usage counter state holds a negative count")
	}
	return &Counter{s: s}, nil
}

// Add reads lines, the next raw records of the window, in log order.
func (c *Counter) Add(lines [][]byte) {
	for _, l := range lines {
		c.s.Lines++
		if redacted(l) {
			c.s.Redacted++
			continue
		}
		if c.s.Harness == HarnessCodex {
			c.codexLine(l)
		} else {
			c.claudeLine(l)
		}
	}
}

// Usage is Count over every line added so far.
func (c *Counter) Usage() Usage {
	u := Usage{Redacted: c.s.Redacted}
	switch {
	case c.s.Harness != HarnessCodex:
		for _, r := range c.s.Messages {
			u.count(r.Model, r.Tokens)
		}
		c.s.Loose.into(&u)
		u.Unreadable = c.s.ClaudeUnreadable
		if u.Captured() {
			u.Source = UsageClaudeMessage
		}
	case c.s.PerResponse:
		c.s.Resp.into(&u)
		u.Unreadable = c.s.RespUnreadable
		if u.Captured() {
			u.Source = UsageCodexResponse
		}
	default:
		c.s.Cum.into(&u)
		u.Unreadable = c.s.CumUnreadable
		if u.Captured() {
			u.Source = UsageCodexCumulative
		}
	}
	return u
}

// claudeLine counts each assistant message once: Claude Code writes one line
// per content block with the message's usage repeated, and the last line of
// a message holds its final counts. A line with no message id counts alone.
func (c *Counter) claudeLine(l []byte) {
	var r claudeUsageRecord
	if json.Unmarshal(l, &r) != nil || r.Type != claudeAssistant || r.Message.Usage == nil {
		return
	}
	m := r.Message.Usage
	n, ok := counts(m.Input, m.Output, m.CacheRead, m.CacheWrite)
	if !ok {
		c.s.ClaudeUnreadable++
		return
	}
	resp := claudeResponse{ModelName(r.Message.Model), Tokens{n[0], n[1], n[2], n[3]}}
	if r.Message.ID == "" {
		c.s.Loose.count(resp.Model, resp.Tokens)
		return
	}
	if c.s.Messages == nil {
		c.s.Messages = map[string]claudeResponse{}
	}
	c.s.Messages[r.Message.ID] = resp
}

// codexLine feeds both Codex sources; Usage picks token_usage_record per
// response id when the window held any, else the rises of token_count's
// running total.
func (c *Counter) codexLine(l []byte) {
	var r codexUsageRecord
	if json.Unmarshal(l, &r) != nil {
		return
	}
	switch {
	case r.Type == "token_usage_record":
		c.s.PerResponse = true
		c.codexResponse(r)
	case r.Type == "turn_context", r.Type == "event_msg" && r.Payload.Type == "token_count" && r.Payload.Info != nil:
		c.codexCumulative(r)
	}
}

func (c *Counter) codexResponse(r codexUsageRecord) {
	t, ok := r.Payload.Usage.tokens()
	if !ok {
		c.s.RespUnreadable++
		return
	}
	if id := r.Payload.ResponseID; id != "" {
		if c.s.Seen[id] {
			return
		}
		if c.s.Seen == nil {
			c.s.Seen = map[string]bool{}
		}
		c.s.Seen[id] = true
	}
	c.s.Resp.count(ModelName(r.Payload.Model), t)
}

func (c *Counter) codexCumulative(r codexUsageRecord) {
	if r.Type == "turn_context" {
		// A turn that names no model keeps the session's model.
		if r.Payload.Model != "" {
			c.s.Model = r.Payload.Model
		}
		return
	}
	total, okT := r.Payload.Info.Total.tokens()
	last, okL := r.Payload.Info.Last.tokens()
	if !okT || !okL {
		c.s.CumUnreadable++
		return
	}
	var add Tokens
	switch prev := c.s.Prev; {
	case prev == nil:
		add = last
	case total == *prev:
		return // the same total again: no new response
	default:
		add = Tokens{total.Input - prev.Input, total.Output - prev.Output, total.CacheRead - prev.CacheRead, total.CacheWrite - prev.CacheWrite}
		if add.Input < 0 || add.Output < 0 || add.CacheRead < 0 || add.CacheWrite < 0 {
			add = last // the running total restarted
		}
	}
	c.s.Prev = &total
	c.s.Cum.count(ModelName(c.s.Model), add)
}
