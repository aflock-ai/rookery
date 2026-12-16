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
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func downRelay(s OwnerSocket, calls *atomic.Int32) *StdioRelay {
	return &StdioRelay{Platform: testPlatform, Socket: s, UID: os.Getuid(), Version: "v-test", Log: io.Discard, Bearer: tokenOf(agentToken, calls)}
}

// With no socket the relay still completes the handshake, and what it says is
// the action list for the agent.
func TestDownServerCompletesTheHandshakeWithInstructions(t *testing.T) {
	s := sockAt(shortBase(t))
	got := speak(t, downRelay(s, nil), initLine, initedMsg)
	if len(got) != 1 {
		t.Fatalf("%d answers to an initialize and a notification, want 1", len(got))
	}
	res := result(t, got[0])
	info, _ := res["serverInfo"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" || info["name"] != "cilockd" || info["version"] != "v-test" {
		t.Fatalf("initialize result %v", res)
	}
	if res["instructions"] != DownInstructions {
		t.Fatalf("instructions %q", res["instructions"])
	}
	for _, must := range []string{"cilockd is not running", "`cilock -d`", "serves loopback TCP instead", "CILOCK_EXPERIMENTAL_DAEMON=1 cilock daemon status", DownTool,
		"on this machine with this user's own toolchain", "not root"} {
		if !strings.Contains(DownInstructions, must) {
			t.Errorf("the instructions lack %q", must)
		}
	}
}

// cilockd chooses no check and grades nothing (cilockd-agent-led-gates.md
// section 6): what the agent is told while cilockd is down says the agent
// chooses what runs and Pushgate decides, on every OS, and never that cilockd
// runs the gate's checks.
func TestDownInstructionsSayTheAgentChoosesAndPushgateDecides(t *testing.T) {
	for name, ins := range map[string]string{"unix": DownInstructions, "windows": WindowsDownInstructions} {
		for _, must := range []string{"commands this agent chooses", "Pushgate decides"} {
			if !strings.Contains(ins, must) {
				t.Errorf("%s instructions lack %q", name, must)
			}
		}
		for _, mustNot := range []string{"gate's checks", "pinned step"} {
			if strings.Contains(ins, mustNot) {
				t.Errorf("%s instructions say %q", name, mustNot)
			}
		}
	}
}

// The start spelling in the instructions is the one the serve role takes.
func TestDownInstructionsNameTheRealStartAndCheckCommands(t *testing.T) {
	if StartCommand != "cilock -d" {
		t.Fatalf("StartCommand %q: cli/daemon_flag.go's flagless serve role is the owner-only socket (cilockd-mcp-socket.md D6)", StartCommand)
	}
	if !strings.HasPrefix(CheckCommand, "CILOCK_EXPERIMENTAL_DAEMON=1 cilock daemon status") {
		t.Fatalf("CheckCommand %q: cli/daemon.go hides the daemon group behind CILOCK_EXPERIMENTAL_DAEMON", CheckCommand)
	}
}

// One read-only tool, whose answer says what was tried and the error, and
// nothing else is served.
func TestDownServerServesOnlyItsStatusTool(t *testing.T) {
	s := sockAt(shortBase(t))
	got := speak(t, downRelay(s, nil), initLine,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		callArgs(3, DownTool, map[string]any{}),
		callArgs(4, "status", map[string]any{}),
		callArgs(5, RoutedPrefix+"whoami", map[string]any{}),
		`{"jsonrpc":"2.0","id":6,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":7,"method":"ping"}`)
	tools, _ := result(t, answer(t, got, float64(2)))["tools"].([]any)
	if len(tools) != 1 {
		t.Fatalf("listed %v, want only %s", tools, DownTool)
	}
	tool := tools[0].(map[string]any)
	if tool["name"] != DownTool || tool["annotations"].(map[string]any)["readOnlyHint"] != true {
		t.Fatalf("tool %v", tool)
	}
	st := result(t, answer(t, got, float64(3)))
	text := st["content"].([]any)[0].(map[string]any)["text"].(string)
	sc := st["structuredContent"].(map[string]any)
	if st["isError"] == true || !strings.Contains(text, DownInstructions) || !strings.Contains(text, "Tried: "+s.Path) ||
		sc["running"] != false || sc["socket"] != s.Path || sc["start_command"] != StartCommand || !strings.Contains(sc["error"].(string), "no such file") {
		t.Fatalf("status answer %v", st)
	}
	for _, id := range []float64{4, 5} {
		if answer(t, got, id)["error"] == nil {
			t.Errorf("a tool other than %s was served: %v", DownTool, answer(t, got, id))
		}
	}
	if answer(t, got, float64(6))["error"] == nil {
		t.Errorf("a method outside the degraded set was served")
	}
	if answer(t, got, float64(7))["result"] == nil {
		t.Errorf("ping was not answered")
	}
}

// A socket the owner did not make is degraded too, and never dialed.
func TestDownServerRefusesAWrongModeSocket(t *testing.T) {
	s := sockAt(shortBase(t))
	if err := os.Mkdir(s.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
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
	var calls atomic.Int32
	got := speak(t, downRelay(s, &calls), initLine, callArgs(3, DownTool, map[string]any{}), callArgs(4, RoutedPrefix+"whoami", map[string]any{}))
	sc := result(t, answer(t, got, float64(3)))["structuredContent"].(map[string]any)
	if !strings.Contains(sc["error"].(string), "mode") {
		t.Fatalf("status %v", sc)
	}
	if answer(t, got, float64(4))["error"] == nil || calls.Load() != 0 || hits.Load() != 0 {
		t.Fatalf("a call was relayed or a token fetched: token fetched %d, squatter connections %d", calls.Load(), hits.Load())
	}
}

// It never reaches for loopback TCP, whatever the daemon's state: every
// connection its HTTP client makes while it runs is a dial of the owner's own
// socket, and a direct request for a TCP address is not carried out.
func TestDownServerNeverFallsBackToTCP(t *testing.T) {
	s := sockAt(shortBase(t))
	r := downRelay(s, nil)
	var mu sync.Mutex
	var seen [][2]string
	r.dials = func(network, addr string) {
		mu.Lock()
		seen = append(seen, [2]string{network, addr})
		mu.Unlock()
	}
	speak(t, r, initLine, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, callArgs(3, DownTool, map[string]any{}), callArgs(4, "status", map[string]any{}))
	mu.Lock()
	during := len(seen)
	mu.Unlock()
	if during != 0 {
		t.Fatalf("the degraded server made %d connection attempts; it should make none", during)
	}
	tr, ok := r.httpClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport %T", r.httpClient().Transport)
	}
	if c, err := tr.DialContext(context.Background(), "tcp", ListenAddr); err == nil {
		_ = c.Close()
		t.Fatal("the relay's client dialed a TCP address")
	}
}

// When cilockd is up at launch, `cilock mcp` is the relay and the degraded
// server never appears.
func TestARunningDaemonIsRelayedNotDegraded(t *testing.T) {
	s := routedOwnerDaemon(t, newFakeHosted(t))
	got := speak(t, downRelay(s, nil), initLine, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if _, has := result(t, answer(t, got, float64(1)))["instructions"]; has {
		t.Fatal("a running daemon's connection was given the degraded instructions")
	}
	if names := listedNames(t, answer(t, got, float64(2))); len(names) < 2 || names["status"] == nil {
		t.Fatalf("a running daemon's tool list is the degraded one: %v", names)
	}
}

// A connection that began while cilockd was down says, when asked, that it is
// up now and what to do about it; a new launch relays.
func TestDownServerSaysWhenTheDaemonHasComeUp(t *testing.T) {
	uid := os.Getuid()
	s := sockAt(shortBase(t))
	pr, pw := io.Pipe()
	var out strings.Builder
	done := make(chan error, 1)
	r := downRelay(s, nil)
	go func() { done <- r.Run(context.Background(), pr, &out) }()
	_, _ = pw.Write([]byte(initLine + "\n"))
	// Bring cilockd up at the same path, as `cilock -d` would.
	raw, err := ListenOwner(context.Background(), s, uid)
	if err != nil {
		t.Fatal(err)
	}
	id := NewOwnerIdentity(s, uid, io.Discard)
	id.Check(context.Background())
	h, _ := Handler(Config{Identity: id, Registry: fixedRegistry(false), Tools: fakeTools{}, PlatformURL: "https://platform.example"})
	srv := &http.Server{Handler: h, ConnContext: ConnContext}
	go func() { _ = srv.Serve(OwnerListener(raw, id, uid, io.Discard)) }()
	defer func() { _ = srv.Close() }()
	_, _ = pw.Write([]byte(callArgs(3, DownTool, map[string]any{}) + "\n"))
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "cilockd answers now") {
		t.Fatalf("the status tool did not notice the daemon: %q", out.String())
	}
}

// A 2026-07-28 client opens with server/discover and never sends initialize;
// it gets the same instructions, and its other results carry the modern members.
func TestDownServerAnswersDiscoveryAndModernRequests(t *testing.T) {
	s := sockAt(shortBase(t))
	got := speak(t, downRelay(s, nil),
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	d := result(t, answer(t, got, float64(1)))
	versions, _ := d["supportedVersions"].([]any)
	if d["instructions"] != DownInstructions || d["resultType"] != "complete" || len(versions) != 2 || d["cacheScope"] != "public" {
		t.Fatalf("discover result %v", d)
	}
	if d["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any)["name"] != "cilockd" {
		t.Fatalf("discover names no server: %v", d)
	}
	l := result(t, answer(t, got, float64(2)))
	if l["resultType"] != "complete" || len(l["tools"].([]any)) != 1 {
		t.Fatalf("modern tools/list %v", l)
	}
	c := speak(t, downRelay(s, nil), `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cilockd_status","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	if res := result(t, c[0]); res["resultType"] != "complete" || res["isError"] == true {
		t.Fatalf("modern tools/call %v", res)
	}
}

// A message past the limit stops the relay before it is all in memory.
func TestRelayRefusesAnOverlongLineWithoutBufferingIt(t *testing.T) {
	r := &StdioRelay{Platform: testPlatform, Socket: sockAt(shortBase(t)), UID: os.Getuid(), Log: io.Discard}
	err := r.Run(context.Background(), io.LimitReader(zeroReader{}, 3*maxRelayLine), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("err %v, want an over-the-limit refusal of a stream with no newline", err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

// When no cilockd answers on the socket, every hint names the one command
// that keeps it running across logins as well as the one that starts it now
// (#25858): the relay's not-running answer, the start hint and the
// instructions an agent reads.
func TestSocketDownHintsNameTheLoginServiceInstall(t *testing.T) {
	if InstallCommand != "CILOCK_EXPERIMENTAL_DAEMON=1 cilock daemon install" {
		t.Fatalf("InstallCommand %q: cli/daemon_install_other.go is `install` under the hidden daemon group", InstallCommand)
	}
	s := sockAt(shortBase(t))
	ch := SocketChannel(s, os.Geteuid())
	detail, hint, ok := ch.NotRunning(fmt.Errorf("stat: %w", os.ErrNotExist))
	if !ok || !strings.Contains(detail, s.Path) {
		t.Fatalf("an absent socket is not read as not running: %q %v", detail, ok)
	}
	for name, text := range map[string]string{"not-running hint": hint, "start hint": ch.StartHint, "relay answer": ch.unreachable(os.ErrNotExist), "instructions": DownInstructions} {
		if !strings.Contains(text, "`"+StartCommand+"`") || !strings.Contains(text, "`"+InstallCommand+"`") {
			t.Errorf("%s does not name both `%s` and `%s`: %q", name, StartCommand, InstallCommand, text)
		}
	}
	// A socket that is there but refused is not "start it": no install hint
	// for what is someone else's.
	if _, h, ok := ch.NotRunning(os.ErrPermission); ok || strings.Contains(h, InstallCommand) {
		t.Errorf("a refused socket got a start hint: %q", h)
	}
}

// The login-service install is named only where there is one (#25937):
// macOS and Linux. Elsewhere the hint is the start command alone, and the
// agent's instructions scope the install to macOS and Linux.
func TestSocketStartHintNamesTheInstallOnlyOnMacOSAndLinux(t *testing.T) {
	s := sockAt(shortBase(t))
	for _, goos := range []string{"darwin", "linux", "freebsd", "openbsd", "netbsd", "dragonfly", "illumos", "solaris", "aix"} {
		ch := socketChannel(s, os.Geteuid(), goos)
		_, hint, _ := ch.NotRunning(os.ErrNotExist)
		want := goos == "darwin" || goos == "linux"
		for name, text := range map[string]string{"not-running hint": hint, "start hint": ch.StartHint} {
			if !strings.Contains(text, "`"+StartCommand+"`") || strings.Contains(text, InstallCommand) != want {
				t.Errorf("%s %s: %q", goos, name, text)
			}
		}
	}
	if !strings.Contains(DownInstructions, "On macOS and Linux, to have it start at every login") {
		t.Errorf("the instructions offer the install on every OS: %q", DownInstructions)
	}
}
