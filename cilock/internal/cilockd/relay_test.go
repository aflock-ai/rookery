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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// unsignedJWT is a token with the claims the daemon reads. The daemon never
// verifies a signature (the hosted MCP does), so none is needed here.
func unsignedJWT(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]any{"alg": "ES256", "typ": "at+jwt"}) + "." + enc(claims) + ".c2ln"
}

var (
	agentToken  = unsignedJWT(map[string]any{"principal_kind": "agent", "agent_purpose": "mcp", "sub": "agent-1"})
	personToken = unsignedJWT(map[string]any{"principal_kind": "mcp_connection", "sub": "person-1"})
	uploadToken = unsignedJWT(map[string]any{"principal_kind": "agent", "agent_purpose": "upload", "sub": "agent-1"})
	// expiredAgent is agent-shaped but the fake hosted MCP refuses it, as the
	// real one refuses a revoked or expired token.
	expiredAgent = unsignedJWT(map[string]any{"principal_kind": "agent", "agent_purpose": "mcp", "sub": "agent-gone"})
)

// fakeHosted is the hosted MCP as cilockd sees it: a stateless go-sdk server
// behind a bearer check. It serves whoami, pushgate_preflight (echoes its
// input), pushgate_needs_status (answers insufficient_scope in-band) and
// pushgate_unlisted, which it answers when called but never lists, so a test
// can tell the daemon's catalog check from the hosted guard. It records
// every request it receives.
type fakeHosted struct {
	mu   sync.Mutex
	seen []*http.Request
	srv  *httptest.Server
}

type preflightIn struct {
	Repo   string `json:"repo"`
	Commit string `json:"commit,omitempty"`
}

func newFakeHosted(t *testing.T) *fakeHosted {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "judge", Version: "test"}, nil)
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}
	srv.AddTool(&mcp.Tool{Name: "whoami", Description: "who", InputSchema: noArguments, Annotations: ro},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "agent-1"}}, StructuredContent: map[string]any{"principal_kind": "agent", "scopes": []string{"mcp:agent"}}}, nil
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "pushgate_preflight", Description: "preflight", Annotations: ro},
		func(_ context.Context, _ *mcp.CallToolRequest, in preflightIn) (*mcp.CallToolResult, map[string]any, error) {
			return nil, map[string]any{"repo": in.Repo, "commit": in.Commit, "ready": false, "missing": []string{"local-ring"}}, nil
		})
	srv.AddTool(&mcp.Tool{Name: "pushgate_needs_status", Description: "needs", InputSchema: noArguments},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "insufficient_scope: pushgate:repo-read"}},
				StructuredContent: map[string]any{"error": "insufficient_scope", "scope": "pushgate:repo-read"}}, nil
		})
	srv.AddTool(&mcp.Tool{Name: "pushgate_unlisted", Description: "never listed", InputSchema: noArguments},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "answered"}}}, nil
		})
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			res, err := next(ctx, method, req)
			if lr, ok := res.(*mcp.ListToolsResult); ok && err == nil {
				var kept []*mcp.Tool
				for _, tl := range lr.Tools {
					if tl.Name != "pushgate_unlisted" {
						kept = append(kept, tl)
					}
				}
				lr.Tools = kept
			}
			return res, err
		}
	})
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	f := &fakeHosted{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		f.mu.Lock()
		c := r.Clone(context.Background())
		c.Body = io.NopCloser(strings.NewReader(string(body)))
		f.seen = append(f.seen, c)
		f.mu.Unlock()
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+agentToken {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", resource_metadata="https://platform.example/.well-known/oauth-protected-resource/mcp"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
			return
		}
		sdk.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeHosted) requests() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*http.Request(nil), f.seen...)
}

// calledTools is the tools/call names the fake received, in order.
func (f *fakeHosted) calledTools(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, r := range f.requests() {
		var req struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		b, _ := io.ReadAll(r.Body)
		if json.Unmarshal(b, &req) == nil && req.Method == "tools/call" {
			out = append(out, req.Params.Name)
		}
	}
	return out
}

// routedDaemon serves cilockd with hosted routing to f and no minter, for an
// unregistered caller on the owner socket: routed tools need a caller the
// kernel named on an owner channel, not an enrollment, because the authority
// is the token's alone.
func routedDaemon(t *testing.T, f *fakeHosted) string {
	t.Helper()
	return routedDaemonFor(t, f, &ownerCaller)
}

// routedDaemonFor is routedDaemon for caller.
func routedDaemonFor(t *testing.T, f *fakeHosted, caller *Caller) string {
	t.Helper()
	return serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(false), Tools: fakeTools{},
		PlatformURL: "https://platform.example", Hosted: &Relay{Endpoint: f.srv.URL + "/mcp"}}, caller)
}

// TestLoopbackTCPCallersTokenIsNeverRelayed: a relay with no minter relays an
// agent's own token only for a caller the kernel named on an owner channel
// (SO_PEERCRED, LOCAL_PEERCRED, the Windows owner pipe). Every TCP source is
// refused for each way a token can be
// presented: the listing carries the setup tool, which names `cilock mcp`,
// and no hosted tool, the call is refused, and the hosted MCP receives
// nothing (cilockd-mcp-token.md D4). Each source is tried, so admitting any
// TCP source, or dropping the check, turns this red.
func TestLoopbackTCPCallersTokenIsNeverRelayed(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	unix := func(by string) *Caller {
		return &Caller{OS: "linux", UID: "1000", Username: "agent", VerifiedBy: by, Cookie: "42"}
	}
	win := func(by string) *Caller {
		return &Caller{OS: "windows", SID: sid, Username: "agent", VerifiedBy: by, Cookie: "3"}
	}
	cases := []struct {
		name   string
		caller *Caller
		relays bool
	}{
		{"so_peercred", unix(mcptools.VerifiedBySoPeer), true},
		{"local_peercred", unix(mcptools.VerifiedByLocalPeer), true},
		{"owner pipe", win(mcptools.VerifiedByPipeToken), true},
		{"sock_diag", unix(mcptools.VerifiedBySockDiag), false},
		{"pcblist_n", unix(mcptools.VerifiedByPcblistN), false},
		{"GetExtendedTcpTable", win(mcptools.VerifiedByGetExtendedTCPTable), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeHosted(t)
			addr := routedDaemonFor(t, f, tc.caller)
			via := map[string]string{"MCP-Protocol-Version": legacyEra, AgentTokenHeader: agentToken, ExpectPlatformHeader: f.srv.URL}
			for _, hdr := range []map[string]string{withBearer(agentToken), via} {
				_, list := mcpPost(t, addr, hdr, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
				names := listedNames(t, list)
				_, call := mcpPost(t, addr, hdr, callArgs(2, RoutedPrefix+"whoami", map[string]any{}))
				res, _ := call["result"].(map[string]any)
				if tc.relays {
					if _, ok := names[RoutedPrefix+"whoami"]; !ok || res == nil || res["isError"] == true {
						t.Fatalf("%v: an owner-channel caller's token was not relayed: %v %v", hdr, names, call)
					}
					continue
				}
				setup, ok := names[AgentSetupTool]
				if !ok || !strings.Contains(fmt.Sprint(setup["description"]), "cilock mcp") {
					t.Fatalf("%v: want the setup tool naming cilock mcp, got %v", hdr, names)
				}
				for n := range names {
					if strings.HasPrefix(n, RoutedPrefix) && n != AgentSetupTool {
						t.Fatalf("%v: listed hosted tool %s", hdr, n)
					}
				}
				if res == nil || res["isError"] != true {
					t.Fatalf("%v: want a refusal, got %v", hdr, call)
				}
			}
			// No token at all: a caller off the owner channels is listed
			// nothing routed (the daemon's own surface is unchanged) and a
			// routed call is refused with the same instruction.
			_, list := mcpPost(t, addr, legacy(""), `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
			for n := range listedNames(t, list) {
				if strings.HasPrefix(n, RoutedPrefix) {
					t.Fatalf("no token: listed routed tool %s", n)
				}
			}
			_, call := mcpPost(t, addr, legacy(""), callArgs(4, RoutedPrefix+"whoami", map[string]any{}))
			if res, _ := call["result"].(map[string]any); res == nil || res["isError"] != true ||
				(!tc.relays && !strings.Contains(fmt.Sprint(res), "cilock mcp")) {
				t.Fatalf("no token: want a refusal naming cilock mcp, got %v", call)
			}
			if n := len(f.requests()); !tc.relays && n != 0 {
				t.Fatalf("the hosted MCP received %d requests from a caller off the owner channels", n)
			}
		})
	}
}

func withBearer(tok string) map[string]string {
	return map[string]string{"MCP-Protocol-Version": legacyEra, "Authorization": "Bearer " + tok}
}

func callArgs(id int, tool string, args map[string]any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	return string(b)
}

// directPost sends one request to the hosted MCP as the agent would without
// cilockd and returns the JSON-RPC response.
func directPost(t *testing.T, f *fakeHosted, tok, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", legacyEra)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func listedNames(t *testing.T, resp map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, tl := range result(t, resp)["tools"].([]any) {
		m := tl.(map[string]any)
		out[m["name"].(string)] = m
	}
	return out
}

// TestRelayListsTheHostedCatalogUnderThePrefix: with the agent's MCP token,
// tools/list carries the daemon's tools and every tool the hosted catalog
// lists for that token, each under RoutedPrefix with the hosted schema and
// description unchanged. A tool the catalog does not list is not listed.
func TestRelayListsTheHostedCatalogUnderThePrefix(t *testing.T) {
	f := newFakeHosted(t)
	addr := routedDaemon(t, f)
	_, routed := mcpPost(t, addr, withBearer(agentToken), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, direct := directPost(t, f, agentToken, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	got := listedNames(t, routed)
	want := listedNames(t, direct)
	if len(want) != 3 {
		t.Fatalf("fake hosted lists %v", want)
	}
	for name, hosted := range want {
		r, ok := got[RoutedPrefix+name]
		if !ok {
			t.Fatalf("routed listing lacks %s: %v", RoutedPrefix+name, got)
		}
		r["name"] = name
		if !reflect.DeepEqual(r, hosted) {
			t.Fatalf("%s listed as %v, hosted lists %v", name, r, hosted)
		}
	}
	if _, ok := got[RoutedPrefix+"pushgate_unlisted"]; ok {
		t.Fatal("a tool the hosted catalog does not list was listed")
	}
	if got["status"] == nil || got["identity"] == nil || got["version"] == nil {
		t.Fatalf("the daemon's own tools are missing: %v", got)
	}
}

// TestRelayListsNothingRoutedWithoutAnAgentToken: no token, a person's
// connection token, or an upload bearer routes nothing, and none of them is
// sent anywhere. The daemon's own listing is unchanged.
func TestRelayListsNothingRoutedWithoutAnAgentToken(t *testing.T) {
	f := newFakeHosted(t)
	addr := routedDaemon(t, f)
	for _, hdr := range []map[string]string{legacy(""), withBearer(personToken), withBearer(uploadToken), withBearer("not-a-jwt"),
		{"MCP-Protocol-Version": legacyEra, "Authorization": "Basic " + agentToken}} {
		_, resp := mcpPost(t, addr, hdr, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		for name := range listedNames(t, resp) {
			if strings.HasPrefix(name, RoutedPrefix) {
				t.Fatalf("%v listed routed tool %s", hdr, name)
			}
		}
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("the hosted MCP received %d requests for tokens the daemon does not route", n)
	}
}

// TestRoutedCallAnswersAsTheDirectCall is the differential: for a success,
// an in-band insufficient_scope, a JSON-RPC error from bad arguments, and a
// token the hosted MCP refuses, the routed answer is the direct answer.
func TestRoutedCallAnswersAsTheDirectCall(t *testing.T) {
	f := newFakeHosted(t)
	addr := routedDaemon(t, f)
	cases := []struct {
		name string
		tok  string
		tool string
		args map[string]any
	}{
		{"success", agentToken, "pushgate_preflight", map[string]any{"repo": "acme/app", "commit": "abc123"}},
		{"no-arguments tool", agentToken, "whoami", map[string]any{}},
		{"insufficient_scope", agentToken, "pushgate_needs_status", map[string]any{}},
		{"bad arguments", agentToken, "pushgate_preflight", map[string]any{"repo": 7}},
	}
	shapes := map[string]func(map[string]any) bool{
		"success": func(r map[string]any) bool {
			res, _ := r["result"].(map[string]any)
			sc, _ := res["structuredContent"].(map[string]any)
			return res["isError"] != true && sc["repo"] == "acme/app"
		},
		"no-arguments tool": func(r map[string]any) bool { res, _ := r["result"].(map[string]any); return res != nil },
		"insufficient_scope": func(r map[string]any) bool {
			res, _ := r["result"].(map[string]any)
			sc, _ := res["structuredContent"].(map[string]any)
			return res["isError"] == true && sc["error"] == "insufficient_scope"
		},
		"bad arguments": func(r map[string]any) bool {
			res, _ := r["result"].(map[string]any)
			return r["error"] != nil || res["isError"] == true
		},
	}
	for _, c := range cases {
		_, direct := directPost(t, f, c.tok, callArgs(9, c.tool, c.args))
		if !shapes[c.name](direct) {
			t.Fatalf("%s: the direct answer is not the case under test: %v", c.name, direct)
		}
		_, routed := mcpPost(t, addr, withBearer(c.tok), callArgs(9, RoutedPrefix+c.tool, c.args))
		if !reflect.DeepEqual(routed, direct) {
			t.Errorf("%s: routed %v\ndirect %v", c.name, routed, direct)
		}
	}
}

// TestRoutedRefusalCarriesTheHostedChallenge: a token the hosted MCP refuses
// (revoked, expired) answers a tool error whose structured content carries
// the hosted status and WWW-Authenticate challenge verbatim.
func TestRoutedRefusalCarriesTheHostedChallenge(t *testing.T) {
	f := newFakeHosted(t)
	addr := routedDaemon(t, f)
	direct, _ := directPost(t, f, expiredAgent, callArgs(1, "whoami", map[string]any{}))
	_, resp := mcpPost(t, addr, withBearer(expiredAgent), callArgs(2, RoutedPrefix+"whoami", map[string]any{}))
	r := result(t, resp)
	sc, _ := r["structuredContent"].(map[string]any)
	if r["isError"] != true || sc == nil || sc["hosted_status"] != float64(direct) ||
		sc["www_authenticate"] != `Bearer error="invalid_token", resource_metadata="https://platform.example/.well-known/oauth-protected-resource/mcp"` {
		t.Fatalf("refusal %v (direct status %d)", resp, direct)
	}
}

// TestRelayDoesNotServeAToolTheHostedCatalogDoesNotList: the hosted server
// would answer pushgate_unlisted, but its catalog does not list it for this
// token, so the daemon refuses it and never sends the call.
func TestRelayDoesNotServeAToolTheHostedCatalogDoesNotList(t *testing.T) {
	f := newFakeHosted(t)
	addr := routedDaemon(t, f)
	if _, direct := directPost(t, f, agentToken, callArgs(1, "pushgate_unlisted", map[string]any{})); direct["result"] == nil {
		t.Fatalf("precondition: the fake hosted answers the unlisted tool: %v", direct)
	}
	_, resp := mcpPost(t, addr, withBearer(agentToken), callArgs(2, RoutedPrefix+"pushgate_unlisted", map[string]any{}))
	if resp["result"] != nil || resp["error"] == nil {
		t.Fatalf("the daemon served an unlisted tool: %v", resp)
	}
	if got := f.calledTools(t); !reflect.DeepEqual(got, []string{"pushgate_unlisted"}) {
		t.Fatalf("hosted tools/call received %v; only the direct precondition call may appear", got)
	}
}

// TestRoutedCallUsesOnlyTheAgentsToken: every request the daemon sends the
// hosted MCP carries exactly the caller's own agent token, and nothing else
// the caller sent (cookies, session ids, forwarding headers) and nothing the
// daemon holds. A call with no agent token is refused in the daemon and
// sends nothing.
func TestRoutedCallUsesOnlyTheAgentsToken(t *testing.T) {
	f := newFakeHosted(t)
	addr := routedDaemon(t, f)
	t.Setenv("CILOCK_TOKEN", "node-credential")
	for _, tok := range []string{"", personToken, uploadToken} {
		hdr := legacy("")
		if tok != "" {
			hdr = withBearer(tok)
		}
		_, resp := mcpPost(t, addr, hdr, callArgs(1, RoutedPrefix+"whoami", map[string]any{}))
		if r, _ := resp["result"].(map[string]any); r == nil || r["isError"] != true {
			t.Fatalf("token %q: want a refusal, got %v", tok, resp)
		}
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("refused calls reached the hosted MCP %d times", n)
	}
	hdr := withBearer(agentToken)
	hdr["Cookie"] = "session=person"
	hdr["Mcp-Session-Id"] = "s-1"
	hdr["X-Forwarded-For"] = "10.0.0.1"
	_, resp := mcpPost(t, addr, hdr, callArgs(2, RoutedPrefix+"whoami", map[string]any{}))
	if r := result(t, resp); r["isError"] == true {
		t.Fatalf("routed whoami: %v", resp)
	}
	reqs := f.requests()
	if len(reqs) == 0 {
		t.Fatal("nothing reached the hosted MCP")
	}
	for _, r := range reqs {
		if got := r.Header.Values("Authorization"); !reflect.DeepEqual(got, []string{"Bearer " + agentToken}) {
			t.Fatalf("hosted saw Authorization %v", got)
		}
		for _, h := range []string{"Cookie", "Mcp-Session-Id", "X-Forwarded-For", "Origin"} {
			if r.Header.Get(h) != "" {
				t.Fatalf("hosted saw the caller's %s header", h)
			}
		}
	}
}

// TestRoutedNameCollisionIsRefused: a daemon whose own tools already use a
// routed name refuses to build, so a cilock command can never be shadowed by
// a hosted tool or the reverse.
func TestRoutedNameCollisionIsRefused(t *testing.T) {
	_, err := Handler(Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(false), Tools: collidingTools{},
		PlatformURL: "https://platform.example", Hosted: &Relay{Endpoint: "https://platform.example/mcp"}})
	if err == nil {
		t.Fatal("a command tool under the routed prefix was accepted")
	}
}

type collidingTools struct{ fakeTools }

func (collidingTools) ListTools() map[string]any {
	return map[string]any{"tools": []map[string]any{{"name": RoutedPrefix + "whoami", "inputSchema": map[string]any{"type": "object"}}}}
}
