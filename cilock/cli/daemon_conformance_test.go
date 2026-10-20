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

// The MCP conformance harness: the daemon `_serve` runs (runListener over
// daemonConfig, with the real boot self-test), driven by the official go-sdk
// client over a real socket, in both protocol eras. The one substitution is
// the kernel's connection table: CI runs as one uid and the daemon refuses
// its own, so a fixed PeerLookup names the caller. The test name matches the
// cilockd matrix's CILOCKD_CLI_RUN, so it runs on the linux, macOS and
// Windows legs.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	legacyMCPEra = "2025-06-18"
	modernMCPEra = "2026-07-28"
	// conformancePlatform is a closed loopback port, so a live tool that
	// probes the installed platform (doctor, whoami) fails fast and never
	// leaves the host.
	conformancePlatform = "https://127.0.0.1:1"
)

// fixedLookup names one caller for every connection: the test seam for the
// kernel's connection table.
type fixedLookup struct{ c mcptools.Caller }

func (f fixedLookup) Lookup(*net.TCPConn) (mcptools.Caller, error) { return f.c, nil }

var conformanceCaller = mcptools.Caller{OS: runtime.GOOS, UID: "4242", Username: "agent", VerifiedBy: mcptools.VerifiedBySockDiag, Cookie: "9"}

// startConformanceDaemon runs the daemon on a loopback port until the test
// ends and returns its /mcp URL and whether its self-test passed.
func startConformanceDaemon(t *testing.T, registered bool) (string, bool) {
	t.Helper()
	id := cilockd.NewIdentity(t.TempDir(), io.Discard)
	passed := id.Check(context.Background())
	cfg, err := daemonConfig(id, conformancePlatform, "conformance")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Registry = fixedRegistration(registered)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runListener(ctx, ln, cfg, fixedLookup{conformanceCaller}, io.Discard, func() error { return nil })
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("the daemon stopped with %v", err)
		}
	})
	return "http://" + ln.Addr().String() + "/mcp", passed
}

// eraTransport sends every request with the Host the daemon serves, and with
// legacy set forces 2025-06-18, which the go-sdk client has no option for:
// server/discover is answered "method not found" here, so the client falls
// back to initialize, whose version is rewritten. It records the version
// header of every request the daemon received.
type eraTransport struct {
	legacy bool
	mu     sync.Mutex
	seen   map[string]bool
	status map[string]int // the last HTTP status per JSON-RPC method
}

func (e *eraTransport) statusOf(method string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status[method]
}

var initVersion = regexp.MustCompile(`"protocolVersion":"[^"]*"`)

func (e *eraTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Host = cilockd.ListenAddr
	var body []byte
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		body = b
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(body, &msg)
	if e.legacy && msg.Method == "server/discover" {
		out := `{"jsonrpc":"2.0","id":` + string(msg.ID) + `,"error":{"code":-32601,"message":"method not found"}}`
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(out)), Request: req}, nil
	}
	if e.legacy && msg.Method == "initialize" {
		body = initVersion.ReplaceAll(body, []byte(`"protocolVersion":"`+legacyMCPEra+`"`))
	}
	if body != nil {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}
	if v := req.Header.Get("MCP-Protocol-Version"); v != "" && req.Method == http.MethodPost {
		e.mu.Lock()
		e.seen[v] = true
		e.mu.Unlock()
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err == nil && msg.Method != "" {
		e.mu.Lock()
		e.status[msg.Method] = resp.StatusCode
		e.mu.Unlock()
	}
	return resp, err
}

func connectConformance(t *testing.T, url string, legacy bool) (*mcp.ClientSession, *eraTransport) {
	t.Helper()
	cs, tr, err := dialConformance(url, legacy, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs, tr
}

// dialConformance connects a go-sdk client; opts with a list-changed handler
// makes a 2026-07-28 client open subscriptions/listen during Connect.
func dialConformance(url string, legacy bool, opts *mcp.ClientOptions) (*mcp.ClientSession, *eraTransport, error) {
	tr := &eraTransport{legacy: legacy, seen: map[string]bool{}, status: map[string]int{}}
	client := mcp.NewClient(&mcp.Implementation{Name: "cilockd-conformance", Version: "0"}, opts)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: url, HTTPClient: &http.Client{Transport: tr}, MaxRetries: -1}, nil)
	return cs, tr, err
}

var subscribing = &mcp.ClientOptions{ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {}}

func callTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (*mcp.CallToolResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
}

// refusalCode returns a tool result's cilockd refusal code, after checking
// the isError shape every refusal has: isError, a code in structuredContent,
// and the cilockd-refusal: line among the text content.
func conformanceRefusal(t *testing.T, what string, res *mcp.CallToolResult) string {
	t.Helper()
	sc, _ := res.StructuredContent.(map[string]any)
	code, _ := sc["code"].(string)
	if !res.IsError || code == "" {
		return ""
	}
	line := false
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok && strings.HasPrefix(tc.Text, "cilockd-refusal: ") {
			line = true
		}
	}
	if !line && code != cilockd.CodeIdentitySelfTestFailed {
		t.Errorf("%s: refusal %s carries no cilockd-refusal: line: %+v", what, code, res.Content)
	}
	return code
}

// happyArgs are well-formed arguments for each live tool. offline names the
// ones whose command succeeds on a host with no network or session; the rest
// must still run (no daemon refusal), and answer the command's own result.
var happyArgs = map[string]map[string]any{
	"attestors_list":    {"format": "json"},
	"attestors_schema":  {"args": []string{"git"}},
	"bundle_inspect":    {"args": []string{"/nonexistent/bundle.tar.gz"}},
	"completion":        {"args": []string{"bash"}},
	"daemon_mcp-parity": {"json": true},
	"daemon_render":     {"platform": "linux"},
	"daemon_status":     {"json": true},
	"doctor":            {"json": true},
	"license":           {},
	"policy_input":      {"args": []string{"/nonexistent/envelope.json"}},
	"policy_validate":   {"policy": "/nonexistent/policy.json"},
	"skill_show":        {},
	"tools_list":        {"format": "json"},
	"tools_show":        {"args": []string{"git"}},
	"tools_standards":   {"format": "json"},
	"tools_test-plan":   {"format": "json"},
	"verify":            {},
	"verify-bundle":     {"bundle": "/nonexistent/bundle.json"},
	"version":           {"json": true},
	"whoami":            {"json": true},
}

var offline = map[string]bool{
	"attestors_list": true, "completion": true, "daemon_mcp-parity": true, "daemon_render": true,
	"license": true, "tools_list": true, "tools_standards": true, "tools_test-plan": true, "version": true,
}

func TestDaemonConformanceGoSDKClient(t *testing.T) {
	reg, err := daemonMCPRegistry()
	if err != nil {
		t.Fatal(err)
	}
	live := reg.LiveToolNames()
	var deferred []string
	for _, tool := range reg.Tools() {
		if tool.Class != mcptools.Live {
			deferred = append(deferred, tool.Name)
		}
	}
	for _, name := range live {
		if _, ok := happyArgs[name]; !ok {
			t.Fatalf("live tool %q has no happy-path arguments in this harness", name)
		}
	}
	if len(happyArgs) != len(live) || len(deferred) == 0 {
		t.Fatalf("%d happy-path entries for %d live tools, %d deferred", len(happyArgs), len(live), len(deferred))
	}
	for _, era := range []struct {
		version string
		legacy  bool
	}{{legacyMCPEra, true}, {modernMCPEra, false}} {
		t.Run(era.version, func(t *testing.T) {
			url, passed := startConformanceDaemon(t, false)
			cs, tr := connectConformance(t, url, era.legacy)
			if got := cs.InitializeResult().ProtocolVersion; got != era.version {
				t.Fatalf("negotiated %s, want %s", got, era.version)
			}
			if runtime.GOOS == "windows" {
				// No peer lookup on Windows yet, so the self-test fails and
				// only the handshake and the refusal are served.
				if passed {
					t.Fatal("the self-test passed on Windows, which has no lookup")
				}
				res, err := callTool(t, cs, "status", nil)
				if err != nil || conformanceRefusal(t, "status", res) != cilockd.CodeIdentitySelfTestFailed {
					t.Fatalf("status: %+v, %v", res, err)
				}
				res, err = callTool(t, cs, "version", map[string]any{})
				if err != nil || conformanceRefusal(t, "version", res) != cilockd.CodeIdentitySelfTestFailed {
					t.Fatalf("a live tool under a failed self-test: %+v, %v, want the self-test refusal", res, err)
				}
				return
			}
			if !passed {
				t.Fatal("the identity self-test failed on this host")
			}
			assertListed(t, cs, live)
			for _, name := range live {
				res, err := callTool(t, cs, name, happyArgs[name])
				if err != nil {
					t.Errorf("%s: %v", name, err)
					continue
				}
				if res.Meta["caller"] == nil {
					t.Errorf("%s: no _meta.caller", name)
				}
				if code := conformanceRefusal(t, name, res); code != "" {
					t.Errorf("%s: refused %s with well-formed arguments", name, code)
				} else if offline[name] && res.IsError {
					t.Errorf("%s: %+v", name, res.Content)
				}
				res, err = callTool(t, cs, name, map[string]any{"cilockd-no-such-argument": true})
				if err != nil || conformanceRefusal(t, name+" invalid", res) != mcptools.CodeRequestSchema || res.Meta["caller"] == nil {
					t.Errorf("%s with an unknown argument: %+v, %v", name, res, err)
				}
			}
			if !tr.seen[era.version] || len(tr.seen) != 1 {
				t.Errorf("requests carried protocol versions %v, want only %s", tr.seen, era.version)
			}
			// An unregistered caller is refused every deferred tool before
			// the MCP server sees the call, as the tool's own isError result
			// with the code, the remedy and the caller (cilock-d-ux.md F4).
			// It used to be HTTP 403, which the go-sdk client reads as a dead
			// transport: the agent saw "Forbidden" and lost the session. One
			// session now takes every refusal and still answers after them.
			cs, _ = connectConformance(t, url, era.legacy)
			for _, name := range deferred {
				res, err := callTool(t, cs, name, map[string]any{})
				if err != nil || conformanceRefusal(t, name, res) != cilockd.CodeCallerUnregistered || res.Meta["caller"] == nil {
					t.Errorf("deferred %s for an unregistered caller: %+v, %v", name, res, err)
				}
			}
			if res, err := callTool(t, cs, "version", map[string]any{}); err != nil || res.IsError {
				t.Errorf("the session after every unregistered refusal: %+v, %v", res, err)
			}
		})
	}
}

func assertListed(t *testing.T, cs *mcp.ClientSession, live []string) {
	t.Helper()
	listed := map[string]int{}
	for tool, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		listed[tool.Name]++
	}
	for _, name := range append([]string{"status", "identity"}, live...) {
		if listed[name] != 1 {
			t.Errorf("tools/list carries %q %d times", name, listed[name])
		}
	}
}

// An enrolled caller is still refused every deferred tool, by the dispatcher
// this time: a 200 isError result with the deferred-custody code and the
// caller in _meta, never an HTTP status, so one session takes every refusal
// and still answers the next call. The go-sdk client drops a session on any
// 4xx or 5xx, which is right only for an unregistered caller.
func TestDaemonConformanceDeferredToolsForAnEnrolledCaller(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no peer lookup on Windows yet; TestDaemonConformanceGoSDKClient covers the refusal")
	}
	reg, err := daemonMCPRegistry()
	if err != nil {
		t.Fatal(err)
	}
	url, _ := startConformanceDaemon(t, true)
	cs, _ := connectConformance(t, url, false)
	for _, tool := range reg.Tools() {
		if tool.Class == mcptools.Live {
			continue
		}
		res, err := callTool(t, cs, tool.Name, map[string]any{})
		if err != nil || conformanceRefusal(t, tool.Name, res) != mcptools.CodeToolDeferred || res.Meta["caller"] == nil {
			t.Errorf("deferred %s: %+v, %v", tool.Name, res, errors.Unwrap(err))
		}
	}
	if res, err := callTool(t, cs, "version", map[string]any{}); err != nil || res.IsError {
		t.Fatalf("the session after every deferred refusal: %+v, %v", res, err)
	}
}

// subscriptions/listen, which a 2026-07-28 client with a list-changed handler
// sends during Connect, is acknowledged for an enrolled caller and refused
// 403 for an unregistered one, whose session is then rightly dead.
func TestDaemonConformanceSubscriptionsListen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no peer lookup on Windows yet")
	}
	url, _ := startConformanceDaemon(t, true)
	cs, tr, err := dialConformance(url, false, subscribing)
	if err != nil {
		t.Fatalf("an enrolled caller's subscribing client: %v", err)
	}
	defer func() { _ = cs.Close() }()
	if got := tr.statusOf("subscriptions/listen"); got != http.StatusOK {
		t.Fatalf("subscriptions/listen for an enrolled caller: HTTP %d, want 200", got)
	}
	if res, err := callTool(t, cs, "version", map[string]any{}); err != nil || res.IsError {
		t.Fatalf("version after subscribing: %+v, %v", res, err)
	}
	url, _ = startConformanceDaemon(t, false)
	cs, tr, err = dialConformance(url, false, subscribing)
	if cs != nil {
		_ = cs.Close()
	}
	if got := tr.statusOf("subscriptions/listen"); got != http.StatusForbidden {
		t.Fatalf("subscriptions/listen for an unregistered caller: HTTP %d (%v), want 403", got, err)
	}
}
