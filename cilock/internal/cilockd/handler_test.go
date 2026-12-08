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
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

const statusCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"status","arguments":{}}}`

// serveHandler runs Handler on a real loopback socket, as `cilock daemon
// _serve` does, on an ephemeral port: the Host header still names 7717.
func serveHandler(t *testing.T) string {
	t.Helper()
	return serveIdentity(t, stubIdentity(t, nil))
}

// stubIdentity is an Identity whose self-test returns err, checked once as the
// daemon checks it at boot.
func stubIdentity(t *testing.T, err error) *Identity {
	t.Helper()
	id := &Identity{run: func(context.Context) error { return err }, statePath: filepath.Join(t.TempDir(), "state.json")}
	id.Check(context.Background())
	return id
}

type fixedRegistry bool

func (f fixedRegistry) Registered(Caller) bool { return bool(f) }

// serveIdentity serves Handler with every connection identified as
// testCaller, registered.
func serveIdentity(t *testing.T, id *Identity) string {
	t.Helper()
	return serveWith(t, Config{Identity: id, Registry: fixedRegistry(true)}, &testCaller)
}

// serveWith serves cfg; caller, when non-nil, is attached to every
// connection as ConnContext would attach a verified one.
func serveWith(t *testing.T, cfg Config, caller *Caller) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("cilockd is linux and darwin only")
	}
	ln, err := bind(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h, err := Handler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	if caller != nil {
		srv.ConnContext = func(ctx context.Context, _ net.Conn) context.Context { return mcptools.WithCaller(ctx, *caller) }
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

type wireResult struct {
	status      int
	header      http.Header
	body        []byte
	continue100 bool // the server asked for the body: something read it
}

// roundTrip sends one request with Expect: 100-continue and the body withheld.
// Go's server sends "100 Continue" only when a handler first reads the body,
// so a refusal that arrives with no 100 proves nothing read it.
func roundTrip(t *testing.T, addr, method, path string, hdr map[string]string, body string) wireResult {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, path)
	for k, v := range hdr {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	// What every MCP client sends on a POST to /mcp, unless the test says.
	for k, v := range map[string]string{"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": legacyEra} {
		if _, set := hdr[k]; !set && method == http.MethodPost && path == mcpPath {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	if body != "" {
		fmt.Fprintf(&b, "Expect: 100-continue\r\nContent-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	res := wireResult{}
	if resp.StatusCode == http.StatusContinue {
		res.continue100 = true
		if _, err := io.WriteString(conn, body); err != nil {
			t.Fatal(err)
		}
		if resp, err = http.ReadResponse(br, nil); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _ = resp.Body.Close() }()
	res.status, res.header = resp.StatusCode, resp.Header
	res.body, _ = io.ReadAll(resp.Body)
	return res
}

func refusalCode(t *testing.T, r wireResult) string {
	t.Helper()
	var ref Refusal
	if err := json.Unmarshal(r.body, &ref); err != nil {
		t.Fatalf("%d body is not a refusal: %s", r.status, r.body)
	}
	return ref.Code
}

// TestCD27_OriginHostContentTypeOverASocket is cilockd.md §16 test 27 against
// the handler `_serve` runs: the Origin matrix on POST /mcp, GET /mcp and
// /git/sign-commit, the foreign Host, text/plain, no CORS header anywhere, and
// every refusal before the body is read.
func TestCD27_OriginHostContentTypeOverASocket(t *testing.T) {
	addr := serveHandler(t)
	type route struct {
		method, path, body string
		pass               int // what a request the guard admits gets
	}
	routes := []route{
		{http.MethodPost, "/mcp", statusCall, http.StatusOK},
		{http.MethodGet, "/mcp", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/git/sign-commit", `{}`, http.StatusNotFound}, // guarded, not built yet
	}
	headers := func(r route, origin, host, ct string) map[string]string {
		h := map[string]string{"Host": host, ProtocolHeader: "1"}
		if r.body != "" {
			h["Content-Type"] = ct
		}
		if origin != "" {
			h["Origin"] = origin
		}
		return h
	}
	check := func(t *testing.T, r route, got wireResult, wantStatus int, wantCode string) {
		t.Helper()
		for k := range got.header {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Errorf("response carries CORS header %s", k)
			}
		}
		if got.status != wantStatus {
			t.Fatalf("%s %s: status %d, want %d (%s)", r.method, r.path, got.status, wantStatus, got.body)
		}
		if wantCode != "" {
			if code := refusalCode(t, got); code != wantCode {
				t.Fatalf("%s %s: refusal %s, want %s", r.method, r.path, code, wantCode)
			}
			if got.continue100 {
				t.Fatalf("%s %s: the body was read before the refusal", r.method, r.path)
			}
		}
	}
	for _, r := range routes {
		for _, o := range []string{"", "http://127.0.0.1:7717", "http://localhost:7717", "http://[::1]:7717"} {
			t.Run(r.method+r.path+" origin="+o, func(t *testing.T) {
				check(t, r, roundTrip(t, addr, r.method, r.path, headers(r, o, ListenAddr, "application/json"), r.body), r.pass, "")
			})
		}
		for _, o := range []string{"http://attacker.example", "null", "https://127.0.0.1:7717"} {
			t.Run(r.method+r.path+" origin="+o, func(t *testing.T) {
				check(t, r, roundTrip(t, addr, r.method, r.path, headers(r, o, ListenAddr, "application/json"), r.body), http.StatusForbidden, CodeOriginRefused)
			})
		}
		t.Run(r.method+r.path+" foreign host", func(t *testing.T) {
			check(t, r, roundTrip(t, addr, r.method, r.path, headers(r, "", "attacker.example:7717", "application/json"), r.body), http.StatusForbidden, CodeHostRefused)
		})
		if r.body != "" {
			t.Run(r.method+r.path+" text/plain", func(t *testing.T) {
				check(t, r, roundTrip(t, addr, r.method, r.path, headers(r, "", ListenAddr, "text/plain"), r.body), http.StatusUnsupportedMediaType, CodeContentTypeRefused)
			})
		}
	}
}

// The stateless MCP endpoint opens no stream in either era: everything but
// POST is 405, after the guard.
func TestCD27_MCPAnswersOnlyPost(t *testing.T) {
	addr := serveHandler(t)
	for _, m := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		h := map[string]string{"Host": ListenAddr, "Content-Type": "application/json"}
		got := roundTrip(t, addr, m, "/mcp", h, "")
		if got.status != http.StatusMethodNotAllowed || got.header.Get("Allow") != http.MethodPost {
			t.Fatalf("%s /mcp: %d Allow=%q, want 405 Allow=POST", m, got.status, got.header.Get("Allow"))
		}
	}
	// Path matching is exact: a cleaned spelling is a different, unserved route.
	for _, p := range []string{"//mcp", "/mcp/", "/./mcp"} {
		got := roundTrip(t, addr, http.MethodPost, p, map[string]string{"Host": ListenAddr, ProtocolHeader: "1", "Content-Type": "application/json"}, statusCall)
		if got.status != http.StatusNotFound {
			t.Fatalf("POST %s: %d, want 404 (%s)", p, got.status, got.body)
		}
	}
}

// The status tool names nothing about the caller, and a body the daemon
// cannot read as exactly one JSON-RPC request is never handed on.
func TestCD27_StatusAndMalformedBodies(t *testing.T) {
	addr := serveHandler(t)
	h := map[string]string{"Host": ListenAddr, "Content-Type": "application/json"}
	var ok struct {
		ID     int `json:"id"`
		Result struct {
			StructuredContent map[string]any `json:"structuredContent"`
		} `json:"result"`
	}
	// Trailing whitespace is not a second value: still served.
	got := roundTrip(t, addr, http.MethodPost, "/mcp", h, statusCall+"\r\n")
	if err := json.Unmarshal(got.body, &ok); err != nil || got.status != http.StatusOK || ok.ID != 7 || ok.Result.StructuredContent == nil {
		t.Fatalf("status call: %d %s %v", got.status, got.body, err)
	}
	if sc := ok.Result.StructuredContent; len(sc) != 4 || sc["daemon"] != "cilockd" || sc["listener"] != "http://"+ListenAddr+mcpPath || sc["identity_selftest"] != statusPass {
		t.Fatalf("status carries %v, want exactly daemon, protocol, listener, identity_selftest", sc)
	}
	for body, code := range map[string]float64{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"attest_run"}}`: -32602, // no such tool here
		`not json`:              -32700,
		statusCall + `garbage`:  -32700, // one value, then trailing bytes
		statusCall + `{"id":2}`: -32700, // one value, then a second object
		statusCall + `[]`:       -32700,
		`[` + statusCall + `]`:  -32700, // a batch is not served by the stub
		`{"id":1,"method":"tools/call","params":{"name":"status"}}`: -32700,
	} {
		var e struct {
			Error struct{ Code float64 } `json:"error"`
		}
		got := roundTrip(t, addr, http.MethodPost, "/mcp", h, body)
		if err := json.Unmarshal(got.body, &e); err != nil || e.Error.Code != code {
			t.Fatalf("%s: %s, want error %v", body, got.body, code)
		}
	}
}

// cilockd offers an HTTP client nothing to sign in to: no OAuth discovery
// document and no 401 challenge. A client registered against the loopback URL
// with no header of its own (the /mcp card's lines before the socket flip,
// docs/design/planned/cilockd-mcp-socket.md D6) therefore never obtains a token
// for it and never sends one, so such a registration left behind by the flip
// has no bearer to hand whoever binds the port.
func TestLoopbackOffersNoSignIn(t *testing.T) {
	addr := serveHandler(t)
	for _, p := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration", "/register", "/authorize", "/token"} {
		got := roundTrip(t, addr, http.MethodGet, p, map[string]string{"Host": ListenAddr}, "")
		if got.status < 400 || got.status == http.StatusUnauthorized || got.header.Get("WWW-Authenticate") != "" {
			t.Fatalf("GET %s: %d WWW-Authenticate=%q, want a refusal with no sign-in challenge", p, got.status, got.header.Get("WWW-Authenticate"))
		}
	}
	h := map[string]string{"Host": ListenAddr, "Content-Type": "application/json"}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + legacyEra + `","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	} {
		got := roundTrip(t, addr, http.MethodPost, mcpPath, h, body)
		if got.status == http.StatusUnauthorized || got.header.Get("WWW-Authenticate") != "" {
			t.Fatalf("POST /mcp with no Authorization: %d WWW-Authenticate=%q, want no sign-in challenge (%s)", got.status, got.header.Get("WWW-Authenticate"), got.body)
		}
	}
}
