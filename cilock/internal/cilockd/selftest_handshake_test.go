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
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

// failedDaemon serves a daemon whose self-test failed: connections arrive
// with no caller, as admitConn admits them (ACC-2).
func failedDaemon(t *testing.T) string {
	t.Helper()
	return serveWith(t, Config{Identity: stubIdentity(t, errors.New("shifted offset")), Registry: fixedRegistry(true), Tools: fakeTools{}}, nil)
}

// assertSelfTestReply: a tool answer that is the self-test refusal and
// nothing else, so no principal, workspace or uid reaches the client.
func assertSelfTestReply(t *testing.T, what string, status int, resp map[string]any) {
	t.Helper()
	r, ok := resp["result"].(map[string]any)
	if status != http.StatusOK || !ok || r["isError"] != true {
		t.Fatalf("%s: %d %v, want an isError tool result", what, status, resp)
	}
	sc, _ := r["structuredContent"].(map[string]any)
	if sc["code"] != CodeIdentitySelfTestFailed {
		t.Fatalf("%s: %v, want %s", what, sc, CodeIdentitySelfTestFailed)
	}
	for _, leak := range []string{"caller", "uid", "platform_url", "registered", "session"} {
		if _, ok := sc[leak]; ok {
			t.Errorf("%s carries %q under a failed self-test: %v", what, leak, sc)
		}
	}
}

// A failed self-test still answers the handshake, so a real client reaches
// status and reads the cause instead of rendering daemon-unreachable
// (cilockd.md §3.2); status and identity answer only the refusal, and every
// other tool is refused before the MCP server sees it. Both eras.
func TestSelfTestFailedServesTheHandshakeInBothEras(t *testing.T) {
	for _, era := range []struct {
		name  string
		hello string // the era's first method
		// req returns one request of the era: its headers and its body.
		req func(id int, method, tool string) (map[string]string, string)
	}{
		{legacyEra, "initialize", func(id int, method, tool string) (map[string]string, string) {
			if method == "initialize" { // the version rides in the body
				return nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + legacyEra + `","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
			}
			return legacy(""), rpc(id, method, tool, nil)
		}},
		{modernEra, "server/discover", func(id int, method, tool string) (map[string]string, string) {
			h := map[string]string{"MCP-Protocol-Version": modernEra, "Mcp-Method": method}
			if tool != "" {
				h["Mcp-Name"] = tool
			}
			return h, rpc(id, method, tool, map[string]any{"io.modelcontextprotocol/protocolVersion": modernEra, "io.modelcontextprotocol/clientCapabilities": map[string]any{}})
		}},
	} {
		t.Run(era.name, func(t *testing.T) {
			addr := failedDaemon(t)
			post := func(id int, method, tool string) (int, map[string]any) {
				h, body := era.req(id, method, tool)
				return mcpPost(t, addr, h, body)
			}
			if status, resp := post(1, era.hello, ""); status != http.StatusOK || resp["result"] == nil {
				t.Fatalf("%s: %d %v", era.hello, status, resp)
			}
			status, resp := post(2, "tools/list", "")
			names := map[string]bool{}
			if r, ok := resp["result"].(map[string]any); ok {
				tools, _ := r["tools"].([]any)
				for _, tool := range tools {
					names[tool.(map[string]any)["name"].(string)] = true
				}
			}
			if status != http.StatusOK || !names["status"] || !names["identity"] {
				t.Fatalf("tools/list: %d %v", status, resp)
			}
			for _, tool := range []string{"status", "identity"} {
				status, resp := post(3, "tools/call", tool)
				assertSelfTestReply(t, tool, status, resp)
			}
			status, resp = post(4, "tools/call", "version")
			if status != http.StatusServiceUnavailable || resp["code"] != CodeIdentitySelfTestFailed {
				t.Fatalf("a command tool under a failed self-test: %d %v", status, resp)
			}
		})
	}
}

// rpc is one JSON-RPC request; tool, when set, makes it a call of that tool.
func rpc(id int, method, tool string, meta map[string]any) string {
	params := map[string]any{}
	if tool != "" {
		params["name"], params["arguments"] = tool, map[string]any{}
	}
	if meta != nil {
		params["_meta"] = meta
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	return string(b)
}

// A connection admitted with a caller before the self-test failed is still
// answered only the refusal on identity: the uid it read is no longer one the
// daemon can stand behind.
func TestSelfTestFailedIdentityIgnoresAnEarlierCaller(t *testing.T) {
	addr := serveWith(t, Config{Identity: stubIdentity(t, errors.New("shifted offset")), Registry: fixedRegistry(true)}, &testCaller)
	status, resp := mcpPost(t, addr, legacy(""), call(1, "identity"))
	assertSelfTestReply(t, "identity", status, resp)
}
