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
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// ownerRuntimeDir points the daemon's per-user runtime directory at a short
// 0700 directory, which is what XDG_RUNTIME_DIR (Linux) and TMPDIR (macOS)
// are for a real user.
func ownerRuntimeDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "cks")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	key := "XDG_RUNTIME_DIR"
	if runtime.GOOS == "darwin" {
		key = "TMPDIR"
	}
	t.Setenv(key, d)
	return d
}

type startedOwner struct {
	sock string
	log  *bytes.Buffer
	done chan error
	stop context.CancelFunc
}

func startOwner(t *testing.T) *startedOwner {
	t.Helper()
	base := ownerRuntimeDir(t)
	s := &startedOwner{sock: filepath.Join(base, "cilockd", "mcp.sock"), log: &bytes.Buffer{}, done: make(chan error, 1)}
	var ctx context.Context
	ctx, s.stop = context.WithCancel(context.Background())
	t.Cleanup(s.stop)
	go func() { s.done <- serveListener(ctx, "", s.log) }()
	for i := 0; ; i++ {
		if c, err := net.Dial("unix", s.sock); err == nil {
			_ = c.Close()
			return s
		}
		select {
		case err := <-s.done:
			t.Fatalf("cilockd stopped before it served: %v (log %q)", err, s.log.String())
		case <-time.After(25 * time.Millisecond):
		}
		if i > 400 {
			t.Fatalf("no socket at %s after 10s (log %q)", s.sock, s.log.String())
		}
	}
}

func (s *startedOwner) post(t *testing.T, body string) map[string]any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "http://"+cilockd.ListenAddr+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", s.sock)
		}}}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("not JSON (%d): %q", resp.StatusCode, raw)
	}
	return out
}

// An empty listen address (cilock -d, or --user) serves MCP over the owner's socket, answers status with
// the socket as its listener and the self-test passed, and removes the
// socket on the way out.
func TestServeListenerDefaultsToTheOwnerSocket(t *testing.T) {
	s := startOwner(t)
	resp := s.post(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}}`)
	res, _ := resp["result"].(map[string]any)
	sc, _ := res["structuredContent"].(map[string]any)
	if res == nil || res["isError"] == true || sc["listener"] != "unix:"+s.sock || sc["identity_selftest"] != "pass" {
		t.Fatalf("status over the owner socket: %v", resp)
	}
	who := s.post(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"identity","arguments":{}}}`)
	caller, _ := who["result"].(map[string]any)["structuredContent"].(map[string]any)["caller"].(map[string]any)
	if caller["uid"] != itoa(os.Geteuid()) || (caller["verified_by"] != "so_peercred" && caller["verified_by"] != "local_peercred") {
		t.Fatalf("identity over the owner socket: %v", who)
	}
	s.stop()
	if err := <-s.done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	if _, err := os.Lstat(s.sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the socket outlived the daemon: %v", err)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// loopbackAnswers reports whether anything accepts on cilockd's loopback port.
func loopbackAnswers() bool {
	c, err := net.DialTimeout("tcp4", cilockd.ListenAddr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// lockedLog is a log the daemon goroutine writes while the test reads it.
type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// ownerStatusAnswers is true once the daemon answers the status tool over its
// socket: it has finished starting and serves HTTP.
func ownerStatusAnswers(sock string) bool {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}}`
	req, _ := http.NewRequest(http.MethodPost, "http://"+cilockd.ListenAddr+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// startServeRole runs the real `cilock -d` serve role with opts and env, and
// returns once the listener it chose answers (ready) or it stopped.
func startServeRole(t *testing.T, opts ServeOptions, env []string, ready func() bool) (*lockedLog, chan error, context.CancelFunc) {
	t.Helper()
	log, done := &lockedLog{}, make(chan error, 1)
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go func() {
		done <- serveRole(ctx, opts, serveProcess{env: env, euid: os.Geteuid(), stderr: log, serve: serveListener})
	}()
	for i := 0; !ready(); i++ {
		select {
		case err := <-done:
			if err != nil && strings.Contains(err.Error(), "daemon-serve-as-root") {
				t.Skip("the serve role refuses this uid: ", err)
			}
			t.Fatalf("cilock -d stopped before it served: %v (log %q)", err, log.String())
		case <-time.After(25 * time.Millisecond):
		}
		if i > 400 {
			t.Fatalf("cilock -d did not serve in 10s (log %q)", log.String())
		}
	}
	return log, done, stop
}

// The flip (cilockd-mcp-socket.md D6), end to end: `cilock -d` with no flag
// and no CILOCKD_LISTEN binds the owner-only socket and leaves 127.0.0.1:7717
// closed.
func TestFlaglessDaemonBindsTheSocketAndNotLoopback(t *testing.T) {
	heldBefore := loopbackAnswers()
	sock := filepath.Join(ownerRuntimeDir(t), "cilockd", "mcp.sock")
	log, done, stop := startServeRole(t, ServeOptions{}, []string{"PATH=/usr/bin"}, func() bool {
		return ownerStatusAnswers(sock)
	})
	openWhileServing := loopbackAnswers()
	stop()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	if heldBefore {
		t.Logf("another process already holds %s on this host; the closed-port check is not meaningful here", cilockd.ListenAddr)
	} else if openWhileServing {
		t.Fatalf("a flagless cilock -d left %s listening", cilockd.ListenAddr)
	}
	if !strings.Contains(log.String(), "owner-only socket "+sock) || strings.Contains(log.String(), "loopback TCP") {
		t.Errorf("start log %q, want the owner-only socket and no loopback TCP", log.String())
	}
}

// The opt-in keeps working: CILOCKD_LISTEN (the rendered unit's variable)
// still binds the loopback port, and the start line says it was asked for.
func TestListenOptInStillBindsLoopback(t *testing.T) {
	if loopbackAnswers() {
		t.Skipf("another process holds %s on this host", cilockd.ListenAddr)
	}
	log, done, stop := startServeRole(t, ServeOptions{}, []string{"CILOCKD_LISTEN=" + cilockd.ListenAddr}, loopbackAnswers)
	stop()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	if got := log.String(); !strings.Contains(got, "loopback TCP "+cilockd.ListenAddr+" requested by CILOCKD_LISTEN") || !strings.Contains(got, "serving MCP on http://"+cilockd.ListenAddr+"/mcp") {
		t.Errorf("start log %q does not say CILOCKD_LISTEN asked for loopback TCP and that it is served", got)
	}
}

// With no per-user runtime directory the default start refuses rather than
// fall back to a shared one.
func TestOwnerStartRefusesWithoutARuntimeDirectory(t *testing.T) {
	key := "XDG_RUNTIME_DIR"
	if runtime.GOOS == "darwin" {
		key = "TMPDIR"
	}
	t.Setenv(key, "relative/dir")
	err := serveListener(context.Background(), "", io.Discard)
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("err %v, want a refusal of the relative runtime directory", err)
	}
}

// The owner-socket daemon started as `cilock -d` starts it, with a platform
// configured and no agent enrolled, mints for its owner: its minter answers
// that no agent is enrolled, so tools/list names the setup tool. A serveOwner
// that lost its withOwnerMint call lists no hosted tool at all (#25738).
func TestServeOwnerWiresTheMinter(t *testing.T) {
	state := t.TempDir()
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CILOCK_STATE_DIR", state)
	t.Setenv(installedPlatformEnv, "https://platform.example")
	s := startOwner(t)
	resp := s.post(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools, _ := resp["result"].(map[string]any)["tools"].([]any)
	for _, tool := range tools {
		if m, _ := tool.(map[string]any); m["name"] == cilockd.AgentSetupTool {
			return
		}
	}
	t.Fatalf("tools/list on the owner socket names no %s: %v (log %q)", cilockd.AgentSetupTool, resp, s.log.String())
}
