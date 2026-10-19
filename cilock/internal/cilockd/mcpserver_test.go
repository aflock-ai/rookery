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

package cilockd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

const (
	legacyEra = "2025-06-18"
	modernEra = "2026-07-28"
)

// fakeTools stands in for cdmcp's registry and dispatcher. It lists a tool
// named status, which the daemon's own status must shadow, and a tool whose
// call reports it unknown.
type fakeTools struct{}

func (fakeTools) ListTools() map[string]any {
	tool := func(name string) map[string]any {
		return map[string]any{"name": name, "description": name, "inputSchema": map[string]any{"type": "object"}}
	}
	return map[string]any{"tools": []map[string]any{tool("version"), tool("gone"), tool("status")}}
}

func (fakeTools) Call(ctx context.Context, name string, _ json.RawMessage) (map[string]any, bool) {
	c, ok := mcptools.CallerFrom(ctx)
	if name != "version" || !ok {
		return nil, false
	}
	return map[string]any{"content": []map[string]any{{"type": "text", "text": "v1 for uid " + c.UID}}, "_meta": map[string]any{"caller": c}}, true
}

// mcpPost sends one JSON-RPC request to /mcp as an MCP client would and
// returns the HTTP status and the JSON-RPC response, read from an SSE stream
// or a JSON body.
func mcpPost(t *testing.T, addr string, hdr map[string]string, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+mcpPath, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = ListenAddr
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		for _, line := range strings.Split(string(raw), "\n") {
			if d, ok := strings.CutPrefix(line, "data: "); ok {
				raw = []byte(d)
			}
		}
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func legacy(method string) map[string]string {
	return map[string]string{"MCP-Protocol-Version": legacyEra}
}

func call(id int, tool string) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": map[string]any{}}})
	return string(b)
}

func result(t *testing.T, resp map[string]any) map[string]any {
	t.Helper()
	r, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result in %v", resp)
	}
	return r
}

// TestP07_LegacyEraIsServedByTheSDK: a 2025-06-18 client initializes, lists
// the daemon's tools beside the command tools, and calls identity and a
// command tool; each answer is for the caller the kernel named.
func TestP07_LegacyEraIsServedByTheSDK(t *testing.T) {
	addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), Tools: fakeTools{}, PlatformURL: "https://platform.example"}, &testCaller)
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + legacyEra + `","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
	status, resp := mcpPost(t, addr, nil, init)
	if r := result(t, resp); status != http.StatusOK || r["protocolVersion"] != legacyEra || r["serverInfo"].(map[string]any)["name"] != "cilockd" {
		t.Fatalf("initialize: %d %v", status, resp)
	}
	_, resp = mcpPost(t, addr, legacy(""), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	names := map[string]int{}
	for _, tool := range result(t, resp)["tools"].([]any) {
		names[tool.(map[string]any)["name"].(string)]++
	}
	if names["status"] != 1 || names["identity"] != 1 || names["version"] != 1 {
		t.Fatalf("tools/list names %v", names)
	}
	_, resp = mcpPost(t, addr, legacy(""), call(3, "identity"))
	id := result(t, resp)["structuredContent"].(map[string]any)
	caller := id["caller"].(map[string]any)
	if caller["uid"] != testCaller.UID || caller["verified_by"] != mcptools.VerifiedBySockDiag || id["platform_url"] != "https://platform.example" ||
		id["session"] != SessionNotVisible || id["registered"] != true || id["protocol"] != float64(ProtocolVersion) {
		t.Fatalf("identity %v", id)
	}
	_, resp = mcpPost(t, addr, legacy(""), call(4, "version"))
	if text := result(t, resp)["content"].([]any)[0].(map[string]any)["text"]; text != "v1 for uid "+testCaller.UID {
		t.Fatalf("version: %v", resp)
	}
}

// TestP07_ModernEraIsServedByTheSDK: a 2026-07-28 client calls identity with
// no initialize, its version in the headers and in _meta.
func TestP07_ModernEraIsServedByTheSDK(t *testing.T) {
	addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true)}, &testCaller)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"identity","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"` + modernEra + `","io.modelcontextprotocol/clientCapabilities":{}}}}`
	hdr := map[string]string{"MCP-Protocol-Version": modernEra, "Mcp-Method": "tools/call", "Mcp-Name": "identity"}
	status, resp := mcpPost(t, addr, hdr, body)
	if status != http.StatusOK {
		t.Fatalf("%d %v", status, resp)
	}
	if c := result(t, resp)["structuredContent"].(map[string]any)["caller"].(map[string]any); c["uid"] != testCaller.UID {
		t.Fatalf("modern identity %v", resp)
	}
}

// TestP07_IdentityShowsANamelessCallerByUID: a uid with no account name is
// served, and the text names it the way whoami does.
func TestP07_IdentityShowsANamelessCallerByUID(t *testing.T) {
	nameless := testCaller
	nameless.Username = ""
	addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(false)}, &nameless)
	_, resp := mcpPost(t, addr, legacy(""), call(1, "identity"))
	r := result(t, resp)
	text := r["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, nameless.DisplayName()) || !strings.Contains(text, nameless.Key()) || r["structuredContent"].(map[string]any)["registered"] != false {
		t.Fatalf("identity for a nameless, unregistered caller: %v", r)
	}
}

// TestP07_UnknownCommandToolIsInvalidParams: a listed tool the dispatcher
// does not know is a JSON-RPC -32602, never a result.
func TestP07_UnknownCommandToolIsInvalidParams(t *testing.T) {
	addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), Tools: fakeTools{}}, &testCaller)
	_, resp := mcpPost(t, addr, legacy(""), call(1, "gone"))
	if e, ok := resp["error"].(map[string]any); !ok || e["code"] != float64(-32602) {
		t.Fatalf("unknown tool: %v", resp)
	}
}

// TestP07_AmbiguousBodyCannotReachACommandTool: the daemon classifies a
// request from its own parse and the library dispatches from its own. A body
// whose duplicate or case-variant keys could read as ping or identity to one
// and as a command tool to the other never runs the command for an
// unregistered caller, whichever way either parser reads it.
func TestP07_AmbiguousBodyCannotReachACommandTool(t *testing.T) {
	addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(false), Tools: fakeTools{}}, &testCaller)
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"version"}}`,
		`{"jsonrpc":"2.0","id":1,"Method":"ping","method":"tools/call","params":{"name":"version"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping","params":{"name":"version"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"version","NAME":"identity"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"NAME":"version","name":"identity"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"version","name":"identity"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"version"},"Params":{"name":"identity"}}`,
	} {
		status, resp := mcpPost(t, addr, legacy(""), body)
		if b, _ := json.Marshal(resp); strings.Contains(string(b), "v1 for uid") {
			t.Errorf("%s ran the command tool for an unregistered caller: %d %s", body, status, b)
		}
	}
}

// TestP07_StatusReportsTheSelfTest: status re-runs the self-test, so a
// passing daemon answers the pass and a failing one only the refusal.
func TestP07_StatusReportsTheSelfTest(t *testing.T) {
	addr := serveIdentity(t, stubIdentity(t, nil))
	_, resp := mcpPost(t, addr, legacy(""), statusCall)
	r := result(t, resp)
	if r["isError"] == true || r["structuredContent"].(map[string]any)["identity_selftest"] != statusPass {
		t.Fatalf("passing status: %v", r)
	}
}

// TestP07_RequestWithoutTheProtocolHeaderIsRefused: past initialize, a
// request that names no MCP-Protocol-Version is refused 400 (cilockd.md
// §4.1: pre-2025-06-18 clients are not supported).
func TestP07_RequestWithoutTheProtocolHeaderIsRefused(t *testing.T) {
	addr := serveIdentity(t, stubIdentity(t, nil))
	for _, body := range []string{call(1, "identity"), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`} {
		if status, resp := mcpPost(t, addr, nil, body); status != http.StatusBadRequest {
			t.Errorf("%s: %d %v", body, status, resp)
		}
	}
}

// ListToolsAsServed is what the server sends: the daemon's own status and
// identity once each, with a command tool of the same name shadowed, and the
// other command tools beside them.
func TestListToolsAsServedIsTheServersListing(t *testing.T) {
	raw, err := ListToolsAsServed(Config{Identity: stubIdentity(t, nil), Tools: fakeTools{}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Tools []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	names := map[string]int{}
	for _, tool := range got.Tools {
		names[tool.Name]++
		if tool.Name == toolStatus && tool.Description == toolStatus {
			t.Error("the command tool named status was listed in place of the daemon's own")
		}
	}
	if len(got.Tools) != 4 || names["status"] != 1 || names["identity"] != 1 || names["version"] != 1 || names["gone"] != 1 {
		t.Fatalf("listed %v", names)
	}
}

// Each era's request is one that era's client sends, and the server answers
// both with the same tools and the 2026-07-28 ttlMs field.
func TestListToolsAsServedAtEachEra(t *testing.T) {
	cfg := Config{Identity: stubIdentity(t, nil), Tools: fakeTools{}}
	for _, era := range []string{legacyEra, modernEra} {
		raw, err := ListToolsAsServedAt(cfg, era)
		if err != nil {
			t.Fatalf("%s: %v", era, err)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		tools, _ := got["tools"].([]any)
		if len(tools) != 4 {
			t.Errorf("%s: listed %d tools, want 4: %s", era, len(tools), raw)
		}
		// go-sdk v1.7.0 sends the CacheableResult fields to both eras.
		if _, ok := got["ttlMs"]; !ok {
			t.Errorf("%s: no ttlMs: %s", era, raw)
		}
	}
}
