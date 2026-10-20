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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The structural set is the one place it is defined; everything else, a
// method or tool this table has never heard of included, needs an entry.
func TestCD7_StructuralSet(t *testing.T) {
	live := func(n string) bool { return n == "verify" }
	for _, c := range []struct {
		method, tool string
		want         route
	}{
		{"tools/call", "status", routeStatus},
		{"initialize", "", routeStatus},
		{"notifications/initialized", "", routeStatus},
		{"server/discover", "", routeStatus},
		{"tools/list", "", routeStatus},
		{"ping", "", routeStatus},
		{"tools/call", "identity", routeStatus},
		{"tools/call", "verify", routeStructural},
		{"tools/call", "attest_run", routeOther},
		{"tools/call", "", routeOther},
		{"resources/list", "", routeOther},
		{"Initialize", "", routeOther},
		{"tools/list ", "", routeOther},
		{"initialize", "attest_run", routeStatus}, // a name on a non-call method selects nothing
	} {
		if got := classifyMCP(c.method, c.tool, live); got != c.want {
			t.Errorf("%q %q: %s, want %s", c.method, c.tool, got, c.want)
		}
	}
	if classifyMCP("tools/call", "verify", nil) != routeOther {
		t.Error("with no live-tool hook a live name is served to an unregistered uid")
	}
}

// TestCD7_RegistryReadsOnlyWellFormedNames: the entry name is built from the
// caller's uid or SID, so nothing that is not one can reach the path, and an
// entry that is not a regular file (a symlink, a directory) is no entry.
func TestCD7_RegistryReadsOnlyWellFormedNames(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"uid-1000.json", "sid-S-1-5-21-1-2-3-1001.json"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "uid-1002.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "uid-1000.json"), filepath.Join(dir, "uid-1003.json")); err != nil {
		t.Fatal(err)
	}
	reg := DirRegistry(dir)
	for _, c := range []struct {
		uid, sid string
		want     bool
	}{
		{"1000", "", true},
		{"", "S-1-5-21-1-2-3-1001", true},
		{"1001", "", false},
		{"1002", "", false}, // a directory
		{"1003", "", false}, // a symlink to a real entry
		{"../uid-1000", "", false},
		{"1000.json/..", "", false},
		{"-1", "", false},
		{"4294967296", "", false},
		{"", "S-1-5-21-1-2-3-1001/../..", false},
		{"", "S-1-", false},
		{"1000", "S-1-5-21-1-2-3-1001", false}, // both is neither
		{"", "", false},
	} {
		if got := reg.Registered(Caller{UID: c.uid, SID: c.sid}); got != c.want {
			t.Errorf("uid %q sid %q: %v, want %v", c.uid, c.sid, got, c.want)
		}
	}
	if DirRegistry(filepath.Join(dir, "absent")).Registered(Caller{UID: "1000"}) {
		t.Error("an unreadable store registered a caller")
	}
}

// TestCD7_UnregisteredGetsOnlyTheStructuralSet drives the handler with a
// verified, unregistered caller: the structural set and status are answered,
// everything else is daemon-caller-unregistered with nothing else in it.
func TestCD7_UnregisteredGetsOnlyTheStructuralSet(t *testing.T) {
	addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(false)}, &testCaller)
	h := map[string]string{"Host": ListenAddr, ProtocolHeader: "1", "Content-Type": "application/json"}
	call := func(method, tool string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{"name":"` + tool + `"}}`
	}
	for _, body := range []string{statusCall, call("initialize", ""), call("tools/list", ""), call("ping", ""), call("tools/call", "identity")} {
		if got := roundTrip(t, addr, http.MethodPost, "/mcp", h, body); got.status != http.StatusOK {
			t.Errorf("%s: %d %s", body, got.status, got.body)
		}
	}
	// The stream a client opens after initialize is answered 405, as to an
	// enrolled caller, never refused (handler.go serveMCP).
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		if got := roundTrip(t, addr, m, "/mcp", h, ""); got.status != http.StatusMethodNotAllowed {
			t.Errorf("%s /mcp: %d %s", m, got.status, got.body)
		}
	}
	// A refused tools/call is the tool's own isError result, HTTP 200, so the
	// agent's MCP client reads the code and remedy instead of a dead transport
	// (cilock-d-ux.md F4); the verified caller rides in _meta.
	got := roundTrip(t, addr, http.MethodPost, "/mcp", h, call("tools/call", "attest_run"))
	ref, meta := toolRefusal(t, got)
	if ref.Code != CodeCallerUnregistered || ref.Detail != nil || meta["caller"] == nil {
		t.Errorf("tools/call attest_run: %d %s", got.status, got.body)
	}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/mcp", call("resources/list", "")},
		{http.MethodPost, "/mcp", `not json`},
		{http.MethodPost, "/git/sign-commit", `{}`},
	} {
		got := roundTrip(t, addr, c.method, c.path, h, c.body)
		var ref Refusal
		if err := json.Unmarshal(got.body, &ref); err != nil || got.status != http.StatusForbidden ||
			ref.Code != CodeCallerUnregistered || ref.Detail != nil {
			t.Errorf("%s %s %s: %d %s", c.method, c.path, c.body, got.status, got.body)
		}
	}
}

// TestCD7_NamelessCallerIsServed: a verified uid with no passwd entry has no
// username. The username is display only, so the per-request gate serves it
// like any other caller.
func TestCD7_NamelessCallerIsServed(t *testing.T) {
	nameless := testCaller
	nameless.Username = ""
	addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true)}, &nameless)
	h := map[string]string{"Host": ListenAddr, ProtocolHeader: "1", "Content-Type": "application/json"}
	if got := roundTrip(t, addr, http.MethodPost, "/mcp", h, statusCall); got.status != http.StatusOK {
		t.Fatalf("nameless caller, status: %d %s", got.status, got.body)
	}
}

// TestCD7_NoCallerIsNeverServed: a connection with no verified caller (one
// admitted while the self-test was failing, or a caller that fails
// mcptools' completeness check) gets nothing but the refusal once the
// self-test passes, status included.
func TestCD7_NoCallerIsNeverServed(t *testing.T) {
	partial := testCaller
	partial.Cookie = "0"
	for name, caller := range map[string]*Caller{"none": nil, "partial": &partial} {
		addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true)}, caller)
		h := map[string]string{"Host": ListenAddr, ProtocolHeader: "1", "Content-Type": "application/json"}
		got := roundTrip(t, addr, http.MethodPost, "/mcp", h, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
		if got.status != http.StatusServiceUnavailable || refusalCode(t, got) != CodePeerIdentityUnavailable {
			t.Errorf("%s caller, initialize: %d %s", name, got.status, got.body)
		}
		got = roundTrip(t, addr, http.MethodPost, "/mcp", h, statusCall)
		if ref, meta := toolRefusal(t, got); ref.Code != CodePeerIdentityUnavailable || meta["caller"] != nil {
			t.Errorf("%s caller, status call: %d %s", name, got.status, got.body)
		}
	}
}

// toolRefusal reads a refused tools/call: HTTP 200, a JSON-RPC result with
// isError true, the refusal as structuredContent and as the last text line.
func toolRefusal(t *testing.T, r wireResult) (Refusal, map[string]any) {
	t.Helper()
	var rpc struct {
		Result struct {
			IsError           bool              `json:"isError"`
			StructuredContent Refusal           `json:"structuredContent"`
			Meta              map[string]any    `json:"_meta"`
			Content           []json.RawMessage `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(r.body, &rpc); err != nil || r.status != http.StatusOK || !rpc.Result.IsError {
		t.Fatalf("not an isError tool result: %d %s", r.status, r.body)
	}
	if n := len(rpc.Result.Content); n == 0 || !strings.Contains(string(rpc.Result.Content[n-1]), "cilockd-refusal: ") {
		t.Fatalf("no cilockd-refusal: line in the content: %s", r.body)
	}
	return rpc.Result.StructuredContent, rpc.Result.Meta
}
