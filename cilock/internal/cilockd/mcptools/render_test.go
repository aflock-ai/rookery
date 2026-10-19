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

// jade:ring local

package mcptools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/catalog"
)

// Every code this package answers with is catalogued, so its actor, binding
// and first line come from the one list cilockd.md §4.5 is joined against.
func TestEveryCodeIsCatalogued(t *testing.T) {
	for _, code := range []string{CodeToolDeferred, CodePeerIdentity, CodeRequestSchema, CodePlatformURL, CodeOutputIncomplete, CodeCallDeadline} {
		e, ok := catalog.Lookup(code)
		if !ok {
			t.Errorf("%s is emitted by mcptools but not catalogued", code)
			continue
		}
		if r := refuse(code, "x"); r.Actor != e.Actor || r.FailedBinding != e.Binding || r.Actor == "" {
			t.Errorf("%s: refusal %+v disagrees with catalog %+v", code, r, e)
		}
	}
}

func TestListToolsCarriesEveryToolWithItsClass(t *testing.T) {
	reg, err := Build(newFixture().tree(), fixtureTable)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(reg.ListTools())
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
			Annotations map[string]any `json:"annotations"`
			Meta        map[string]any `json:"_meta"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Tools) != len(reg.Tools()) {
		t.Fatalf("%d listed, %d tools", len(got.Tools), len(reg.Tools()))
	}
	for _, tl := range got.Tools {
		live := tl.Meta["class"] == string(Live)
		if tl.InputSchema["type"] != "object" || tl.Annotations["readOnlyHint"] != live {
			t.Errorf("%s: %+v", tl.Name, tl)
		}
		if !live && !strings.Contains(tl.Description, "deferred") {
			t.Errorf("%s: a deferred tool does not say so: %q", tl.Name, tl.Description)
		}
	}
}

func TestCallToolResultCarriesTheCallerOnEveryAnswer(t *testing.T) {
	fx := newFixture()
	c := caller("1001")
	cases := map[string]Outcome{
		"live":     dispatch(t, fx, &c, "policy_validate", `{"policy":"p"}`),
		"deferred": dispatch(t, fx, &c, "sign", `{}`),
		"schema":   dispatch(t, fx, &c, "policy_validate", `{"nope":1}`),
	}
	for name, out := range cases {
		res, ok := out.CallToolResult()
		if !ok {
			t.Fatalf("%s: not a tool result", name)
		}
		b, _ := json.Marshal(res)
		var got struct {
			Meta struct {
				Caller Caller `json:"caller"`
			} `json:"_meta"`
			IsError    bool           `json:"isError"`
			Structured map[string]any `json:"structuredContent"`
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got.Meta.Caller.UID != "1001" || got.Meta.Caller.VerifiedBy != VerifiedBySockDiag || got.Meta.Caller.Cookie != "4242" {
			t.Errorf("%s: _meta.caller = %+v", name, got.Meta.Caller)
		}
		if refused := out.Refusal != nil; got.IsError != refused {
			t.Errorf("%s: isError %v for refusal %v", name, got.IsError, out.Refusal)
		}
		if out.Refusal != nil {
			e, _ := catalog.Lookup(out.Refusal.Code)
			rem, _ := got.Structured["remediation"].(map[string]any)
			detail, _ := got.Structured["detail"].(map[string]any)
			if got.Structured["code"] != out.Refusal.Code || got.Structured["decision"] != "REFUSED" ||
				got.Structured["failed_binding"] != e.Binding || rem == nil || rem["actor"] != e.Actor ||
				detail == nil || detail["reason"] != out.Refusal.Why {
				t.Errorf("%s: refusal object %v, catalog %+v", name, got.Structured, e)
			}
			var last string
			for _, c := range res["content"].([]map[string]any) {
				last, _ = c["text"].(string)
			}
			if m, ok := catalog.ParseLine(last); !ok || m["code"] != out.Refusal.Code {
				t.Errorf("%s: last content line %q is not the cilockd-refusal: line", name, last)
			}
		}
	}
	// No caller: still a refusal, and no _meta.caller to report.
	res, _ := dispatch(t, fx, nil, "policy_validate", `{"policy":"p"}`).CallToolResult()
	if _, has := res["_meta"]; has || res["isError"] != true {
		t.Errorf("anonymous call rendered %v", res)
	}
	if _, ok := dispatch(t, fx, &c, "nope", `{}`).CallToolResult(); ok {
		t.Error("an unknown tool rendered as a tool result rather than -32602")
	}
}
