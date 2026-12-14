//go:build !windows

// jade:ring local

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

package cilockd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

func TestGitHubRepoSpellings(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/acme/api":                "acme/api",
		"https://github.com/acme/api.git":            "acme/api",
		"https://github.com/acme/api/":               "acme/api",
		"https://x-access-token@github.com/acme/api": "acme/api",
		"git@github.com:acme/api.git":                "acme/api",
		"ssh://git@github.com/acme/api.git":          "acme/api",
		"https://github.com/acme/my.repo_x-1.git":    "acme/my.repo_x-1",
	} {
		got, err := GitHubRepo(in)
		if err != nil || got != want {
			t.Errorf("GitHubRepo(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "https://gitlab.com/acme/api", "https://github.com.evil.example/acme/api", "https://evil.example/github.com/acme/api",
		"https://github.com/acme", "https://github.com/acme/api/extra", "https://github.com/-acme/api", "https://github.com/acme/..",
		"https://user:secret@github.com/acme/api", "file:///github.com/acme/api", "pushgate::https://pushgate.dev/gh/acme/api.git",
		"https://github.com/acme/api\nhttps://github.com/other/x",
		"https://evil.example/?@github.com/acme/api", "https://evil.example/#@github.com/acme/api",
		"https://github.com@evil.example/acme/api", "https://github.com:8443/acme/api",
		"https://github.com/acme/api?x=1", "https://github.com/acme/api#frag", "https://github.com./acme/api",
		"ssh://evil@github.com/acme/api", "ssh://github.com/acme/api", "HTTPS://github.com/acme/api",
		"git@github.com.evil.example:acme/api",
	} {
		if got, err := GitHubRepo(in); err == nil {
			t.Errorf("GitHubRepo(%q) = %q; want a refusal", in, got)
		}
	}
}

func TestReadCIWorkspace(t *testing.T) {
	dir, head := repo(t)
	gitIn(t, dir, "remote", "add", "origin", "https://github.com/acme/api.git")
	gitIn(t, dir, "checkout", "-q", "-b", "feature")
	w, err := ReadCIWorkspace(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	top, _ := filepath.EvalSymlinks(dir)
	if w.Top != top || w.Commit != head || w.Ref != "refs/heads/feature" || w.Repo != "acme/api" {
		t.Fatalf("workspace %+v", w)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if w, err := ReadCIWorkspace(context.Background(), sub); err != nil || w.Top != top {
		t.Fatalf("a subdirectory names the checkout's top: %+v, %v", w, err)
	}
	gitIn(t, dir, "checkout", "-q", "--detach")
	if w, err := ReadCIWorkspace(context.Background(), dir); err != nil || w.Ref != "" {
		t.Fatalf("a detached HEAD has no ref: %+v, %v", w, err)
	}
}

func TestReadCIWorkspaceRefusals(t *testing.T) {
	dir, _ := repo(t)
	if _, err := ReadCIWorkspace(context.Background(), dir); err == nil {
		t.Error("a checkout with no origin was read")
	}
	gitIn(t, dir, "remote", "add", "origin", "https://gitlab.com/acme/api.git")
	if _, err := ReadCIWorkspace(context.Background(), dir); err == nil {
		t.Error("a non-GitHub origin was read")
	}
	if _, err := ReadCIWorkspace(context.Background(), t.TempDir()); err == nil {
		t.Error("a directory that is no checkout was read")
	}
	for _, bad := range []string{"", "relative/dir", dir + "/../" + filepath.Base(dir), dir + "\x00x", strings.Repeat("/a", 3000)} {
		if _, err := ReadCIWorkspace(context.Background(), bad); err == nil {
			t.Errorf("workspace %q was read", bad)
		}
	}
}

// A hostile repository configuration must not launch a program while the
// daemon reads which repository it is.
func TestReadCIWorkspaceRunsNothingFromTheConfig(t *testing.T) {
	dir, _ := repo(t)
	marker := filepath.Join(t.TempDir(), "ran")
	script := filepath.Join(t.TempDir(), "x.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "remote", "add", "origin", "https://github.com/acme/api.git")
	gitIn(t, dir, "config", "core.fsmonitor", script)
	gitIn(t, dir, "config", "core.sshCommand", script)
	if _, err := ReadCIWorkspace(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the repository's configuration launched a program")
	}
}

// ctxWorkspace records the workspace the request carried.
type ctxWorkspace struct {
	fakeWorkspace
	mu2 sync.Mutex
	dir string
	ok  bool
}

func (g *ctxWorkspace) Checkout(ctx context.Context, c mcptools.Caller) (CICheckout, error) {
	g.mu2.Lock()
	g.dir, g.ok = WorkspaceFrom(ctx)
	g.mu2.Unlock()
	return g.fakeWorkspace.Checkout(ctx, c)
}

func workspaceSeen(t *testing.T, listener string, hdr map[string]string) (string, bool) {
	t.Helper()
	g := &ctxWorkspace{fakeWorkspace: *newFakeWorkspace()}
	addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: NewCITools(g, &recRunner{}), Listener: listener}, &callerA)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ci_run","arguments":{"argv":["go"]}}}`
	h := legacy("")
	for k, v := range hdr {
		h[k] = v
	}
	mcpPost(t, addr, h, body)
	g.mu2.Lock()
	defer g.mu2.Unlock()
	return g.dir, g.ok
}

func TestWorkspaceHeaderIsReadOnlyOnTheOwnerSocket(t *testing.T) {
	hdr := map[string]string{WorkspaceHeader: "/home/alice/work/api"}
	if dir, ok := workspaceSeen(t, "unix:/run/user/1000/cilockd/mcp.sock", hdr); !ok || dir != "/home/alice/work/api" {
		t.Fatalf("owner socket: %q, %v", dir, ok)
	}
	for name, l := range map[string]string{"tcp listener": "", "other listener": "tcp:127.0.0.1:7717"} {
		if dir, ok := workspaceSeen(t, l, hdr); ok {
			t.Errorf("%s took a workspace from a caller: %q", name, dir)
		}
	}
	for _, bad := range []string{"relative", "/a/../b", "/a//b", "/a/./b", "/" + strings.Repeat("a", maxWorkspacePath)} {
		if dir, ok := workspaceSeen(t, "unix:/s", map[string]string{WorkspaceHeader: bad}); ok {
			t.Errorf("workspace %q was accepted as %q", bad, dir)
		}
	}
}

// A remote with a primary URL and a mirror is ambiguous: git fetches from the
// first and `config --get` answers the last, so the daemon refuses rather than
// ask Pushgate about the wrong repository.
func TestReadCIWorkspaceRefusesAnOriginWithMoreThanOneURL(t *testing.T) {
	dir, _ := repo(t)
	gitIn(t, dir, "remote", "add", "origin", "https://github.com/acme/api.git")
	if w, err := ReadCIWorkspace(context.Background(), dir); err != nil || w.Repo != "acme/api" {
		t.Fatalf("one URL: %+v, %v", w, err)
	}
	gitIn(t, dir, "config", "--add", "remote.origin.url", "https://github.com/acme/mirror.git")
	if w, err := ReadCIWorkspace(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "more than one URL") {
		t.Fatalf("two URLs: %+v, %v; want a refusal naming the ambiguity", w, err)
	}
}
