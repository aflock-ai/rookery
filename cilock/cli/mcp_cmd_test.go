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

//go:build linux || darwin

// jade:ring local

package cli

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// `cilock mcp` as an agent launches it: stdin to the daemon `cilock -d` serves
// on the owner-only socket, answers on stdout. With nobody enrolled it still
// answers the daemon's own tools and says on stderr why the platform's are
// missing.
func TestMCPCmdRelaysToTheOwnerSocket(t *testing.T) {
	s := startOwner(t) // sets the runtime directory both sides read
	_ = s
	t.Setenv("CILOCK_STATE_DIR", testhome.OwnedDir(t))
	cmd := MCPCmd()
	var out, errb bytes.Buffer
	cmd.SetIn(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"status","arguments":{}}}` + "\n" +
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}` + "\n"))
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	byID := map[float64]map[string]any{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("stdout line %q is not JSON", l)
		}
		byID[m["id"].(float64)] = m
	}
	if len(byID) != 3 {
		t.Fatalf("answers %v, want one each for initialize, status and tools/list", byID)
	}
	sc, _ := byID[2]["result"].(map[string]any)["structuredContent"].(map[string]any)
	if sc["identity_selftest"] != "pass" || !strings.HasPrefix(sc["listener"].(string), "unix:") {
		t.Fatalf("status through cilock mcp: %v", byID[2])
	}
	if tools, _ := byID[3]["result"].(map[string]any)["tools"].([]any); len(tools) == 0 {
		t.Fatalf("tools/list through cilock mcp: %v", byID[3])
	}
	// The shim reads no credential (cilockd-mcp-token.md D9): with nobody
	// enrolled it says nothing of tokens, and the daemon is the one that answers.
	if strings.Contains(errb.String(), "agent token") {
		t.Fatalf("stderr %q: the shim must not look for a token", errb.String())
	}
}

// Where there is no per-user runtime directory (a client launched without
// TMPDIR on macOS, a relative XDG_RUNTIME_DIR) cilock mcp still completes the
// handshake and says what is wrong, rather than exiting under the client.
func TestMCPCmdWithNoRuntimeDirectoryStillAnswers(t *testing.T) {
	key := "XDG_RUNTIME_DIR"
	if runtime.GOOS == "darwin" {
		key = "TMPDIR"
	}
	t.Setenv(key, "relative/dir")
	cmd := MCPCmd()
	var out, errb bytes.Buffer
	cmd.SetIn(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cilockd_status","arguments":{}}}` + "\n"))
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("exited instead of answering: %v", err)
	}
	if !strings.Contains(out.String(), "cilockd is not running") || !strings.Contains(out.String(), "absolute") {
		t.Fatalf("stdout %q, want the instructions and the resolution error", out.String())
	}
}
