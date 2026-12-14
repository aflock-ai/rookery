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

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

type fixedRegistration bool

func (f fixedRegistration) Registered(mcptools.Caller) bool { return bool(f) }

// serveDaemon serves the handler `_serve` builds (daemonConfig), with the
// boot self-test run for real and every connection identified as caller, the
// way the identifying listener would identify it.
func serveDaemon(t *testing.T, registered bool, caller mcptools.Caller) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("cilockd is linux and darwin only")
	}
	id := cilockd.NewIdentity(t.TempDir(), io.Discard)
	if !id.Check(context.Background()) {
		t.Fatal("the identity self-test failed on this host")
	}
	cfg, err := daemonConfig(id, config.DefaultPlatformURL, "test")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Registry = fixedRegistration(registered)
	h, err := cilockd.Handler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second,
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context { return mcptools.WithCaller(ctx, caller) }}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// daemonPost sends one 2025-06-18 JSON-RPC request and returns the HTTP
// status and the decoded body.
func daemonPost(t *testing.T, addr string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = cilockd.ListenAddr
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	b, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func toolCall(id int, name string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": map[string]any{}}}
}

// The daemon serves the live command tools beside status and identity:
// tools/list carries every one of the 20 and no deferred one, a live tool runs for an
// unregistered caller, and every deferred tool is refused, at the door for an
// unregistered caller and by the dispatcher for an enrolled one.
func TestDaemonServesTheLiveToolsAndRefusesTheDeferred(t *testing.T) {
	reg, err := daemonMCPRegistry()
	if err != nil {
		t.Fatal(err)
	}
	live := reg.LiveToolNames()
	if len(live) != 20 {
		t.Fatalf("the table has %d live tools, want 20: %v", len(live), live)
	}
	var deferred []string
	for _, tool := range reg.Tools() {
		if tool.Class != mcptools.Live {
			deferred = append(deferred, tool.Name)
		}
	}
	if len(deferred) == 0 {
		t.Fatal("the table has no deferred tools, so the refusal half would prove nothing")
	}
	caller := mcptools.Caller{OS: runtime.GOOS, UID: "4242", Username: "agent", VerifiedBy: mcptools.VerifiedBySockDiag, Cookie: "7"}

	addr := serveDaemon(t, false, caller)
	status, resp := daemonPost(t, addr, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	listed := map[string]int{}
	if r, ok := resp["result"].(map[string]any); ok {
		tools, _ := r["tools"].([]any)
		for _, tool := range tools {
			listed[tool.(map[string]any)["name"].(string)]++
		}
	}
	if status != http.StatusOK || listed["status"] != 1 || listed["identity"] != 1 {
		t.Fatalf("tools/list: %d %v", status, resp)
	}
	for _, name := range live {
		if listed[name] != 1 {
			t.Errorf("tools/list carries live tool %q %d times, want once", name, listed[name])
		}
	}
	for _, name := range deferred {
		if listed[name] != 0 {
			t.Errorf("tools/list carries deferred tool %q, which no caller can run yet (cilock-d-ux.md F16)", name)
		}
	}

	status, resp = daemonPost(t, addr, toolCall(2, "version"))
	r, _ := resp["result"].(map[string]any)
	meta, _ := r["_meta"].(map[string]any)
	if status != http.StatusOK || r["isError"] == true || meta["caller"] == nil || !strings.Contains(fmt.Sprint(r["content"]), "cilock") {
		t.Fatalf("version for an unregistered caller: %d %v", status, resp)
	}
	for _, name := range deferred {
		status, resp := daemonPost(t, addr, toolCall(3, name))
		r, _ := resp["result"].(map[string]any)
		sc, _ := r["structuredContent"].(map[string]any)
		meta, _ := r["_meta"].(map[string]any)
		if status != http.StatusOK || r["isError"] != true || sc["code"] != cilockd.CodeCallerUnregistered || meta["caller"] == nil {
			t.Errorf("deferred %q for an unregistered caller: %d %v, want an isError result", name, status, resp)
		}
	}

	addr = serveDaemon(t, true, caller)
	for _, name := range deferred {
		status, resp := daemonPost(t, addr, toolCall(4, name))
		r, _ := resp["result"].(map[string]any)
		sc, _ := r["structuredContent"].(map[string]any)
		if status != http.StatusOK || r["isError"] != true || sc["code"] != mcptools.CodeToolDeferred {
			t.Errorf("deferred %q for an enrolled caller: %d %v", name, status, resp)
		}
	}
}
