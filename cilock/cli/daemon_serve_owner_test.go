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

// An empty listen address (cilock -d --user) serves MCP over the owner's socket, answers status with
// the socket as its listener and the self-test passed, and removes the
// socket on the way out.
func TestServeListenerWithNoAddressServesTheOwnerSocket(t *testing.T) {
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
