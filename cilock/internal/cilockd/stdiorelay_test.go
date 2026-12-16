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

package cilockd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ownerDaemon serves cfg on a fresh owner-only socket, the way `cilock -d
// --user` does, for the owner (this process's uid).
func ownerDaemon(t *testing.T, cfg Config) OwnerSocket {
	t.Helper()
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	id := NewOwnerIdentity(s, uid, io.Discard)
	if !id.Check(context.Background()) {
		t.Fatal("owner self-test failed")
	}
	cfg.Identity = id
	h, err := Handler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ConnContext: ConnContext}
	go func() { _ = srv.Serve(OwnerListener(raw, id, uid, io.Discard)) }()
	t.Cleanup(func() { _ = srv.Close() })
	return s
}

func routedOwnerDaemon(t *testing.T, f *fakeHosted) OwnerSocket {
	t.Helper()
	return ownerDaemon(t, Config{Registry: fixedRegistry(false), Tools: fakeTools{}, PlatformURL: "https://platform.example",
		Hosted: &Relay{Endpoint: f.srv.URL + "/mcp", Platform: testPlatform}})
}

func tokenOf(tok string, calls *atomic.Int32) func(context.Context) (string, error) {
	return func(context.Context) (string, error) {
		if calls != nil {
			calls.Add(1)
		}
		return tok, nil
	}
}

// testPlatform is the platform routedOwnerDaemon and the daemons below serve for.
const testPlatform = "https://platform.example"

const (
	initLine  = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	initedMsg = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
)

// speak runs the relay over lines and returns the answers it wrote, parsed.
func speak(t *testing.T, r *StdioRelay, lines ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := r.Run(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("the relay wrote a line that is not JSON: %q", l)
		}
		got = append(got, m)
	}
	return got
}

// answer is the one answer with this id, whatever order they were written in
// (requests are served concurrently).
func answer(t *testing.T, got []map[string]any, id any) map[string]any {
	t.Helper()
	for _, g := range got {
		if g["id"] == id {
			return g
		}
	}
	t.Fatalf("no answer with id %v in %v", id, got)
	return nil
}

func relayFor(s OwnerSocket, tok string, log io.Writer) *StdioRelay {
	return &StdioRelay{Platform: testPlatform, Socket: s, UID: os.Getuid(), Bearer: tokenOf(tok, nil), Log: log}
}

// The differential: for a success, an in-band insufficient_scope, a bad
// argument and a no-argument tool, the call through the stdio relay and the
// owner socket answers as the same call sent straight to the hosted MCP does
// (TestRoutedCallAnswersAsTheDirectCall, the same cases, a different road).
func TestStdioRoutedCallAnswersAsTheDirectCall(t *testing.T) {
	f := newFakeHosted(t)
	s := routedOwnerDaemon(t, f)
	for _, c := range []struct {
		name string
		tool string
		args map[string]any
	}{
		{"success", "pushgate_preflight", map[string]any{"repo": "acme/app", "commit": "abc123"}},
		{"no-arguments tool", "whoami", map[string]any{}},
		{"insufficient_scope", "pushgate_needs_status", map[string]any{}},
		{"bad arguments", "pushgate_preflight", map[string]any{"repo": 7}},
	} {
		_, direct := directPost(t, f, agentToken, callArgs(9, c.tool, c.args))
		got := speak(t, relayFor(s, agentToken, io.Discard), initLine, initedMsg, callArgs(9, RoutedPrefix+c.tool, c.args))
		if len(got) != 2 {
			t.Fatalf("%s: %d answers for an initialize, a notification and a call; want 2", c.name, len(got))
		}
		if routed := answer(t, got, float64(9)); !reflect.DeepEqual(routed, direct) {
			t.Errorf("%s: through cilock mcp %v\ndirect %v", c.name, routed, direct)
		}
	}
}

// The token goes only on the calls the daemon relays, and every hosted
// request carries exactly it.
func TestStdioRelayAddsTheAgentTokenOnlyWhereTheDaemonRelays(t *testing.T) {
	f := newFakeHosted(t)
	s := routedOwnerDaemon(t, f)
	var calls atomic.Int32
	r := &StdioRelay{Platform: testPlatform, Socket: s, UID: os.Getuid(), Bearer: tokenOf(agentToken, &calls), Log: io.Discard}
	speak(t, r, initLine, initedMsg, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if calls.Load() != 0 {
		t.Fatalf("the token was fetched %d times for initialize, a notification and ping", calls.Load())
	}
	got := speak(t, r, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if _, ok := listedNames(t, answer(t, got, float64(3)))[RoutedPrefix+"pushgate_preflight"]; !ok || calls.Load() != 1 {
		t.Fatalf("tools/list over the relay did not carry the routed catalog (token fetched %d times): %v", calls.Load(), got)
	}
	for _, q := range f.requests() {
		if q.Header.Get("Authorization") != "Bearer "+agentToken {
			t.Fatalf("a hosted request carried %q", q.Header.Get("Authorization"))
		}
	}
}

// With no enrolled agent nothing routed is listed or sent; the daemon's own
// tools still answer, and the relay says once, on stderr, why.
func TestStdioRelayWithoutAnAgentRoutesNothing(t *testing.T) {
	f := newFakeHosted(t)
	s := routedOwnerDaemon(t, f)
	var log bytes.Buffer
	r := &StdioRelay{Platform: testPlatform, Socket: s, UID: os.Getuid(), Bearer: func(context.Context) (string, error) { return "", errors.New("no agent principal enrolled") }, Log: &log}
	got := speak(t, r, initLine, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, callArgs(4, RoutedPrefix+"whoami", map[string]any{}))
	for name := range listedNames(t, answer(t, got, float64(3))) {
		if strings.HasPrefix(name, RoutedPrefix) {
			t.Fatalf("listed %s with no agent token", name)
		}
	}
	if res, _ := answer(t, got, float64(4))["result"].(map[string]any); res["isError"] != true {
		t.Fatalf("a routed call with no token was not refused: %v", got)
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("the hosted MCP received %d requests with no agent token", n)
	}
	if strings.Count(log.String(), "no agent token") != 1 {
		t.Fatalf("stderr %q, want the one notice", log.String())
	}
}

// A socket replaced mid-session by one the owner did not make (here a 0666
// squatter's) is never dialed and the token is never even fetched.
func TestStdioRelayNeverSendsATokenToASocketSwappedMidSession(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	id := NewOwnerIdentity(s, uid, io.Discard)
	id.Check(context.Background())
	h, _ := Handler(Config{Identity: id, Registry: fixedRegistry(false), Tools: fakeTools{}, PlatformURL: "https://platform.example"})
	srv := &http.Server{Handler: h, ConnContext: ConnContext}
	go func() { _ = srv.Serve(OwnerListener(raw, id, uid, io.Discard)) }()
	var calls atomic.Int32
	var out strings.Builder
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	r := &StdioRelay{Platform: testPlatform, Socket: s, UID: uid, Bearer: tokenOf(agentToken, &calls), Log: io.Discard}
	go func() { done <- r.Run(context.Background(), pr, &out) }()
	_, _ = pw.Write([]byte(initLine + "\n"))
	_ = raw.Close() // the daemon goes away and removes its socket
	_ = srv.Close()
	ln, err := net.Listen("unix", s.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var hits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = c.Close()
		}
	}()
	if err := os.Chmod(s.Path, 0o666); err != nil {
		t.Fatal(err)
	}
	_, _ = pw.Write([]byte(callArgs(7, RoutedPrefix+"whoami", map[string]any{}) + "\n"))
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"id":7`) || !strings.Contains(out.String(), "mode") {
		t.Fatalf("answers %q, want an error for id 7 naming the mode", out.String())
	}
	if calls.Load() != 0 || hits.Load() != 0 {
		t.Fatalf("token fetched %d times, squatter saw %d connections; want 0 and 0", calls.Load(), hits.Load())
	}
}

// Notifications the relay cannot carry are logged from their own request
// goroutines at once. Log is the caller's writer, which need not be safe for
// concurrent use (a bytes.Buffer here), so the relay serializes its writes
// (#25918). Run under -race.
func TestStdioRelayLogsConcurrentFailuresOneAtATime(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	id := NewOwnerIdentity(s, uid, io.Discard)
	id.Check(context.Background())
	h, _ := Handler(Config{Identity: id, Registry: fixedRegistry(false), Tools: fakeTools{}, PlatformURL: "https://platform.example"})
	srv := &http.Server{Handler: h, ConnContext: ConnContext}
	go func() { _ = srv.Serve(OwnerListener(raw, id, uid, io.Discard)) }()
	var log bytes.Buffer
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	r := &StdioRelay{Platform: testPlatform, Socket: s, UID: uid, Log: &log}
	go func() { done <- r.Run(context.Background(), pr, io.Discard) }()
	_, _ = pw.Write([]byte(initLine + "\n")) // read only after the probe found the daemon
	_ = raw.Close()                          // the daemon goes away and removes its socket
	_ = srv.Close()
	const n = 4 * maxRelayInFlight
	_, _ = pw.Write([]byte(strings.Repeat(initedMsg+"\n", n)))
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(log.String(), "\n"), "\n")
	if len(lines) != n {
		t.Fatalf("%d log lines for %d failed notifications: %q", len(lines), n, log.String())
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "cilock mcp: ") || strings.Count(l, "cilock mcp:") != 1 {
			t.Fatalf("a log line is not one whole failure: %q", l)
		}
	}
}

// A 2026-07-28 client names its protocol in _meta; the relay turns that into
// the headers the daemon reads.
func TestStdioRelayCarriesAModernEraRequest(t *testing.T) {
	s := routedOwnerDaemon(t, newFakeHosted(t))
	got := speak(t, relayFor(s, agentToken, io.Discard),
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	if tools, _ := result(t, got[0])["tools"].([]any); len(tools) == 0 {
		t.Fatalf("no tools: %v", got[0])
	}
}

// Blank lines are ignored and a message that is not a JSON-RPC object is
// answered, not forwarded.
func TestStdioRelayFraming(t *testing.T) {
	s := routedOwnerDaemon(t, newFakeHosted(t))
	got := speak(t, relayFor(s, agentToken, io.Discard), "", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if len(got) != 2 {
		t.Fatalf("%d answers: %v", len(got), got)
	}
	var sawErr, sawPing bool
	for _, g := range got {
		sawErr = sawErr || g["error"] != nil
		sawPing = sawPing || g["id"] == float64(2) && g["result"] != nil
	}
	if !sawErr || !sawPing {
		t.Fatalf("answers %v", got)
	}
}

// A token is minted for one platform's MCP and the daemon sends it to its own:
// with another platform's daemon the routed call is refused in the daemon and
// the hosted MCP sees nothing (the relay names the platform on every request).
func TestStdioRelayCannotHandATokenToADaemonOfAnotherPlatform(t *testing.T) {
	f := newFakeHosted(t)
	s := routedOwnerDaemon(t, f) // relays to the platform f stands in for
	f2 := newFakeHosted(t)
	other := &StdioRelay{Platform: "https://other.example", Socket: s, UID: os.Getuid(), Bearer: tokenOf(agentToken, nil), Log: io.Discard}
	got := speak(t, other, initLine, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, callArgs(4, RoutedPrefix+"whoami", map[string]any{}))
	for name := range listedNames(t, answer(t, got, float64(3))) {
		if strings.HasPrefix(name, RoutedPrefix) {
			t.Fatalf("listed %s for a token meant for another platform", name)
		}
	}
	res, _ := answer(t, got, float64(4))["result"].(map[string]any)
	if res["isError"] != true || !strings.Contains(mustJSON(t, res), "platform_mismatch") {
		t.Fatalf("a routed call with another platform's token: %v", got)
	}
	if len(f.requests()) != 0 || len(f2.requests()) != 0 {
		t.Fatalf("hosted saw %d and %d requests; want 0 and 0", len(f.requests()), len(f2.requests()))
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The daemon behind the socket is replaced, mid-session, by one for another
// platform at the same path. The path still verifies, but the token for the
// first platform goes to neither hosted MCP.
func TestStdioRelayDaemonReplacedByAnotherPlatformGetsNoToken(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	serve := func(platform string, f *fakeHosted) (*net.UnixListener, *http.Server) {
		raw, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatal(err)
		}
		id := NewOwnerIdentity(s, uid, io.Discard)
		id.Check(context.Background())
		h, err := Handler(Config{Identity: id, Registry: fixedRegistry(false), Tools: fakeTools{}, PlatformURL: platform, Hosted: &Relay{Endpoint: f.srv.URL + "/mcp"}})
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h, ConnContext: ConnContext}
		go func() { _ = srv.Serve(OwnerListener(raw, id, uid, io.Discard)) }()
		return raw, srv
	}
	fA, fB := newFakeHosted(t), newFakeHosted(t)
	rawA, srvA := serve("https://a.example", fA)
	// The relay's Platform is the daemon's own endpoint platform, as the CLI computes it.
	platA := strings.TrimSuffix(fA.srv.URL+"/mcp", "/mcp")
	var out strings.Builder
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	r := &StdioRelay{Platform: platA, Socket: s, UID: uid, Bearer: tokenOf(agentToken, nil), Log: io.Discard}
	go func() { done <- r.Run(context.Background(), pr, &out) }()
	_, _ = pw.Write([]byte(initLine + "\n" + `{"jsonrpc":"2.0","id":3,"method":"tools/list"}` + "\n"))
	for deadline := 0; len(fA.requests()) == 0 && deadline < 400; deadline++ {
		time.Sleep(10 * time.Millisecond)
	}
	if len(fA.requests()) == 0 {
		t.Fatal("the first daemon never relayed the listing")
	}
	_ = rawA.Close()
	_ = srvA.Close()
	_, srvB := serve("https://b.example", fB)
	defer func() { _ = srvB.Close() }()
	_, _ = pw.Write([]byte(callArgs(4, RoutedPrefix+"whoami", map[string]any{}) + "\n"))
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := len(fB.requests()); n != 0 {
		t.Fatalf("the replacement daemon's hosted MCP saw %d requests carrying the first platform's token", n)
	}
	if !strings.Contains(out.String(), "platform_mismatch") {
		t.Fatalf("answers %q, want a platform_mismatch refusal", out.String())
	}
}

// Only the calls the daemon relays carry a token: its own tools do not.
func TestStdioRelayFetchesNoTokenForTheDaemonsOwnTools(t *testing.T) {
	s := routedOwnerDaemon(t, newFakeHosted(t))
	var calls atomic.Int32
	r := &StdioRelay{Platform: testPlatform, Socket: s, UID: os.Getuid(), Bearer: tokenOf(agentToken, &calls), Log: io.Discard}
	speak(t, r, initLine, callArgs(2, "status", map[string]any{}), callArgs(3, "identity", map[string]any{}))
	if calls.Load() != 0 {
		t.Fatalf("a token was fetched %d times for status and identity", calls.Load())
	}
}

// The token never rides in Authorization from cilock mcp: a cilockd built
// before AgentTokenHeader reads only Authorization, so it finds none and
// forwards nothing, whatever platform it relays to.
func TestStdioRelayCarriesTheTokenOnlyInItsOwnHeader(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []http.Header
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(ProtocolHeader, "1") // what the startup probe looks for
		if r.Method == http.MethodPost {
			mu.Lock()
			seen = append(seen, r.Header.Clone())
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{"tools":[]}}`))
		}
	})}
	go func() { _ = srv.Serve(raw) }()
	defer func() { _ = srv.Close() }()
	r := &StdioRelay{Platform: testPlatform, Socket: s, UID: uid, Bearer: tokenOf(agentToken, nil), Log: io.Discard}
	speak(t, r, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 {
		t.Fatalf("%d requests reached the daemon", len(seen))
	}
	if got := seen[0].Get("Authorization"); got != "" {
		t.Fatalf("the token rode in Authorization (%q): an older daemon would forward it", got)
	}
	if seen[0].Get(AgentTokenHeader) != agentToken || seen[0].Get(ExpectPlatformHeader) != testPlatform {
		t.Fatalf("headers %v", seen[0])
	}
}

// The daemon takes the token from Authorization (a client that connects
// directly) or from AgentTokenHeader, never both.
func TestAgentBearerAcceptsOneSourceOnly(t *testing.T) {
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	if tok, err := agentBearer(h("Authorization", "Bearer "+agentToken)); err != nil || tok != agentToken {
		t.Fatalf("Authorization: %v", err)
	}
	if tok, err := agentBearer(h(AgentTokenHeader, agentToken)); err != nil || tok != agentToken {
		t.Fatalf("%s: %v", AgentTokenHeader, err)
	}
	for name, hdr := range map[string]http.Header{
		"both":       h("Authorization", "Bearer "+agentToken, AgentTokenHeader, agentToken),
		"two":        h(AgentTokenHeader, agentToken, AgentTokenHeader, agentToken),
		"a person's": h(AgentTokenHeader, personToken),
		"spaced":     h(AgentTokenHeader, "a b"),
		"empty":      h(AgentTokenHeader, ""),
	} {
		if _, err := agentBearer(hdr); err == nil {
			t.Errorf("%s: a token was taken", name)
		}
	}
}

// A 2026-07-28 client's named call reaches the daemon with the method and the
// tool name in headers, as that era requires.
func TestStdioRelayCarriesAModernEraCall(t *testing.T) {
	s := routedOwnerDaemon(t, newFakeHosted(t))
	got := speak(t, relayFor(s, agentToken, io.Discard),
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"status","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	res, _ := got[0]["result"].(map[string]any)
	if res == nil || res["isError"] == true {
		t.Fatalf("a modern named call: %v", got[0])
	}
}

// A token in cilock mcp's header with no platform named is not relayed, for a
// listing or a call.
func TestDaemonRelaysNoTokenThatDoesNotNameItsPlatform(t *testing.T) {
	f := newFakeHosted(t)
	addr := routedDaemon(t, f)
	hdr := map[string]string{"MCP-Protocol-Version": legacyEra, AgentTokenHeader: agentToken}
	_, list := mcpPost(t, addr, hdr, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	for name := range listedNames(t, list) {
		if strings.HasPrefix(name, RoutedPrefix) {
			t.Fatalf("listed %s for a token that names no platform", name)
		}
	}
	_, call := mcpPost(t, addr, hdr, callArgs(2, RoutedPrefix+"whoami", map[string]any{}))
	if res, _ := call["result"].(map[string]any); res["isError"] != true {
		t.Fatalf("a call with an unplatformed token was served: %v", call)
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("the hosted MCP saw %d requests", n)
	}
}

// An event stream is forwarded as it arrives: the first event is on stdout
// while the daemon still holds the stream open.
func TestStdioRelayForwardsEventsAsTheyArrive(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(ProtocolHeader, "1")
		if r.Method != http.MethodPost {
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n"))
		w.(http.Flusher).Flush()
		<-release
		_, _ = w.Write([]byte("data:{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{}}\n\n"))
	})}
	go func() { _ = srv.Serve(raw) }()
	defer func() { _ = srv.Close() }()
	pr, pw := io.Pipe()
	r := &StdioRelay{Platform: testPlatform, Socket: s, UID: uid, Log: io.Discard}
	in := strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"ping"}` + "\n")
	done := make(chan error, 1)
	go func() { done <- r.Run(context.Background(), in, pw); _ = pw.Close() }()
	lines := bufio.NewScanner(pr)
	if !lines.Scan() || !strings.Contains(lines.Text(), "notifications/progress") {
		t.Fatalf("the first event did not reach stdout while the stream was open: %q", lines.Text())
	}
	close(release)
	if !lines.Scan() || !strings.Contains(lines.Text(), `"id":9`) {
		t.Fatalf("the second event (a data: line with no space) was lost: %q", lines.Text())
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A stream that runs into the size limit is an error for the request, never a
// stream that quietly ended.
func TestBoundedReaderReportsTheLimit(t *testing.T) {
	b := &boundedReader{r: strings.NewReader(strings.Repeat("x", 100)), left: 10}
	got, err := io.ReadAll(b)
	if len(got) != 10 || !errors.Is(err, errStreamTooLong) {
		t.Fatalf("read %d bytes, err %v", len(got), err)
	}
	b = &boundedReader{r: strings.NewReader("short"), left: 10}
	if got, err := io.ReadAll(b); err != nil || string(got) != "short" {
		t.Fatalf("a stream under the limit: %q, %v", got, err)
	}
}

// A stream that ends cleanly after progress but before the answer is an error
// for the request, so the client is not left waiting for its id.
func TestStdioRelayReportsAStreamThatEndsBeforeItsAnswer(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(ProtocolHeader, "1")
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n"))
		}
	})}
	go func() { _ = srv.Serve(raw) }()
	defer func() { _ = srv.Close() }()
	got := speak(t, &StdioRelay{Platform: testPlatform, Socket: s, UID: uid, Log: io.Discard}, `{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	if len(got) != 2 || answer(t, got, float64(4))["error"] == nil {
		t.Fatalf("answers %v, want the progress event and an error for id 4", got)
	}
}

// A 2xx with nothing in it is an answer to a notification only.
func TestStdioRelayReportsAnEmptyAnswerToARequest(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(ProtocolHeader, "1")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
		}
	})}
	go func() { _ = srv.Serve(raw) }()
	defer func() { _ = srv.Close() }()
	got := speak(t, &StdioRelay{Platform: testPlatform, Socket: s, UID: uid, Log: io.Discard}, `{"jsonrpc":"2.0","id":8,"method":"ping"}`, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if len(got) != 1 || answer(t, got, float64(8))["error"] == nil {
		t.Fatalf("answers %v, want one error for id 8 and nothing for the notification", got)
	}
}

func TestAnswersRequestComparesDecodedIDs(t *testing.T) {
	q := relayRequest{ID: json.RawMessage(`"a/b"`)}
	if !answersRequest(q, []byte(`{"jsonrpc":"2.0","id":"a\/b","result":{}}`)) {
		t.Fatal(`"a/b" and "a\/b" are one id`)
	}
	if answersRequest(q, []byte(`{"jsonrpc":"2.0","id":"a/c","result":{}}`)) || answersRequest(q, []byte(`{"jsonrpc":"2.0","id":"a/b"}`)) {
		t.Fatal("another id, or no result, answered the request")
	}
}

// An event with no blank line after it was cut off: it is not the answer.
func TestStdioRelayDoesNotTakeATruncatedEventForTheAnswer(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(ProtocolHeader, "1")
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{}}\n")) // no blank line
		}
	})}
	go func() { _ = srv.Serve(raw) }()
	defer func() { _ = srv.Close() }()
	got := speak(t, &StdioRelay{Platform: testPlatform, Socket: s, UID: uid, Log: io.Discard}, `{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	if len(got) != 1 || got[0]["error"] == nil {
		t.Fatalf("answers %v, want one error for id 4", got)
	}
}

// The sequence #25753 names: a client lists tools beside an older cilockd and
// sees the restart tool, the person restarts cilockd on this build, and the
// client's first call after that is the restart tool itself, with no other
// request in between. The shim rechecks the daemon on that call instead of
// telling the person to restart again, and the call reaches the new daemon.
// While the older daemon is still the one running, the shim keeps answering
// the notice and the older daemon is never sent the restart tool.
func TestShimRechecksTheDaemonWhenTheRestartToolIsCalledFirst(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	var mints atomic.Value // "" is the older daemon; "1" the restarted one
	mints.Store("")
	var mu sync.Mutex
	var seen []string // method, the tool name for a call, and the daemon that got it
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var q relayRequest
		_ = json.NewDecoder(req.Body).Decode(&q)
		m, _ := mints.Load().(string)
		mu.Lock()
		seen = append(seen, strings.TrimSpace(q.Method+" "+q.Params.Name)+" mints="+m)
		mu.Unlock()
		if m != "" {
			w.Header().Set(MintsHeader, m)
		}
		w.Header().Set("Content-Type", "application/json")
		switch q.Method {
		case methodToolsList:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(q.ID) + `,"result":{"tools":[{"name":"status","inputSchema":{"type":"object"}}]}}`))
		case methodToolsCall:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(q.ID) + `,"error":{"code":-32602,"message":"unknown tool"}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(q.ID) + `,"result":{}}`))
		}
	})}
	go func() { _ = srv.Serve(raw) }()
	t.Cleanup(func() { _ = srv.Close() })

	rr := &StdioRelay{Platform: testPlatform, Socket: s, UID: uid, Log: io.Discard}
	send := func(msg string) string {
		var out strings.Builder
		rr.handle(context.Background(), []byte(msg), &out)
		return out.String()
	}
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + RestartNoticeTool + `","arguments":{}}}`
	if got := send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); !strings.Contains(got, RestartNoticeTool) {
		t.Fatalf("the older daemon's list carried no restart tool: %s", got)
	}
	if got := send(call); !strings.Contains(got, restartNotice) {
		t.Fatalf("with the older daemon still running the shim did not answer the notice: %s", got)
	}

	mints.Store("1") // the person restarted cilockd on this build
	got := send(call)
	if strings.Contains(got, restartNotice) {
		t.Fatalf("the restarted daemon was never asked; the shim said to restart again: %s", got)
	}
	if !strings.Contains(got, "unknown tool") {
		t.Fatalf("the call did not reach the restarted daemon: %s", got)
	}
	if rr.restartListed.Load() {
		t.Fatal("the shim still holds the restart tool after the daemon said it mints")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, line := range seen {
		if strings.Contains(line, RestartNoticeTool) && strings.HasSuffix(line, "mints=") {
			t.Fatalf("the older daemon was sent the restart tool: %v", seen)
		}
	}
	if last := seen[len(seen)-1]; last != methodToolsCall+" "+RestartNoticeTool+" mints=1" {
		t.Fatalf("requests %v: the last should be the call relayed to the restarted daemon", seen)
	}
}
