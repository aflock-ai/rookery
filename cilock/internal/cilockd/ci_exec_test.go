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
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// The calling agent's process environment never reaches a run: it is not a
// parameter, the profile can set only the names listed, and the request only
// names ciEnvDenied admits.
func TestCIStepEnvIgnoresTheCallersEnvironment(t *testing.T) {
	t.Setenv("PATH", "/evil/bin:/usr/bin")
	t.Setenv("LD_PRELOAD", "/evil/x.so")
	t.Setenv("GOFLAGS", "-toolexec=/evil/wrap")
	env, err := CIStepEnv(
		map[string]string{"PATH": "/opt/tc/bin", "HOME": "/run/ci/h", "LD_PRELOAD": "/profile/x.so", "DYLD_INSERT_LIBRARIES": "/x", "SECRET": "s", "GOCACHE": "/run/ci/gc"},
		map[string]string{"GOFLAGS": "-mod=readonly", "CI": "true"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CI=true", "GOCACHE=/run/ci/gc", "GOFLAGS=-mod=readonly", "HOME=/run/ci/h", "PATH=/opt/tc/bin"}
	if !reflect.DeepEqual(env, want) {
		t.Fatalf("env %q, want %q", env, want)
	}
}

func TestCIStepEnvRefusesWhatTheRequestMayNotSet(t *testing.T) {
	for name, pol := range map[string]map[string]string{
		"PATH":         {"PATH": "/evil"},
		"HOME":         {"HOME": "/evil"},
		"TMPDIR":       {"TMPDIR": "/evil"},
		"loader":       {"LD_PRELOAD": "/evil.so"},
		"dyld":         {"DYLD_INSERT_LIBRARIES": "/evil"},
		"cilock":       {"CILOCK_PLATFORM_URL": "https://evil"},
		"tls trust":    {"SSL_CERT_FILE": "/evil.pem"},
		"proxy":        {"HTTPS_PROXY": "http://evil"},
		"godebug":      {"GODEBUG": "x509ignoreCN=0"},
		"lowercase":    {"goflags": "-x"},
		"equals":       {"A=B": "x"},
		"nul in value": {"GOFLAGS": "a\x00b"},
	} {
		if env, err := CIStepEnv(map[string]string{"PATH": "/opt/tc/bin"}, pol); err == nil {
			t.Errorf("%s: accepted, env %q", name, env)
		}
	}
}

func writeExe(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func hexSHA(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// toolchain returns a root (0755) holding bin/go.
func toolchain(t *testing.T) (root string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no executable is owned by a trusted account on Windows; the resolver refuses every file there")
	}
	root = t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	writeExe(t, filepath.Join(root, "bin", "go"), "real go", 0o755)
	return root
}

func TestResolveCIExecutableUsesTheOperatorsPathNotTheCallers(t *testing.T) {
	root := toolchain(t)
	evil := t.TempDir()
	writeExe(t, filepath.Join(evil, "go"), "fake go", 0o755)
	t.Setenv("PATH", evil+":"+os.Getenv("PATH"))
	exe, f, err := ResolveCIExecutable("go", root, []string{filepath.Join(root, "bin")}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if b, _ := io.ReadAll(f); string(b) != "real go" {
		t.Fatalf("the returned descriptor reads %q; it must be the file that was hashed", b)
	}
	real, _ := filepath.EvalSymlinks(filepath.Join(root, "bin", "go"))
	if exe.Path != real || exe.SHA256 != hexSHA("real go") {
		t.Fatalf("resolved %+v; want the operator's go with digest %s", exe, hexSHA("real go"))
	}
}

func TestResolveCIExecutableRefusals(t *testing.T) {
	root := toolchain(t)
	bin := []string{filepath.Join(root, "bin")}
	outside := t.TempDir()
	writeExe(t, filepath.Join(outside, "go"), "outside", 0o755)
	writeExe(t, filepath.Join(root, "bin", "noexec"), "x", 0o644)
	writeExe(t, filepath.Join(root, "bin", "gw"), "group writable", 0o775)
	if err := os.Mkdir(filepath.Join(root, "bin", "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "go"), filepath.Join(root, "bin", "link")); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		argv0, digest string
		dirs          []string
	}{
		"relative with slash":  {"./go", "", bin},
		"relative nested":      {"bin/go", "", bin},
		"absolute outside":     {filepath.Join(outside, "go"), "", bin},
		"symlink out of root":  {"link", "", bin},
		"digest mismatch":      {"go", hexSHA("another go"), bin},
		"not executable":       {"noexec", "", bin},
		"group writable file":  {"gw", "", bin},
		"directory":            {"adir", "", bin},
		"missing":              {"nope", "", bin},
		"empty":                {"", "", bin},
		"not on operator PATH": {"go", "", []string{outside + "/elsewhere"}},
		"relative PATH entry":  {"go", "", []string{"bin"}},
	} {
		if exe, f, err := ResolveCIExecutable(tc.argv0, root, tc.dirs, tc.digest); err == nil {
			_ = f.Close()
			t.Errorf("%s: resolved %+v", name, exe)
		}
	}
	if _, f, err := ResolveCIExecutable("go", root, bin, "sha256:"+hexSHA("real go")); err != nil {
		t.Errorf("a matching pinned digest was refused: %v", err)
	} else {
		_ = f.Close()
	}
}

// A file the executing uid can replace is not the file that was measured: a
// writable directory above it refuses, even when the file itself is read-only.
func TestResolveCIExecutableRefusesAWritableAncestor(t *testing.T) {
	root := toolchain(t)
	bin := filepath.Join(root, "bin")
	writeExe(t, filepath.Join(bin, "ro"), "read-only in a writable directory", 0o555)
	if err := os.Chmod(bin, 0o777); err != nil {
		t.Fatal(err)
	}
	if exe, f, err := ResolveCIExecutable("ro", root, []string{bin}, ""); err == nil {
		_ = f.Close()
		t.Fatalf("resolved %+v from a world-writable directory", exe)
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o775); err != nil {
		t.Fatal(err)
	}
	if exe, f, err := ResolveCIExecutable("ro", root, []string{bin}, ""); err == nil {
		_ = f.Close()
		t.Fatalf("resolved %+v under a group-writable root", exe)
	}
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func repo(t *testing.T, content ...string) (dir, head string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir = t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	gitIn(t, dir, "init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"+strings.Join(content, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "a.txt")
	gitIn(t, dir, "commit", "-q", "-m", "one")
	return dir, gitIn(t, dir, "rev-parse", "HEAD")
}

func TestVerifyCICheckout(t *testing.T) {
	dir, head := repo(t)
	ctx := context.Background()
	if err := VerifyCICheckout(ctx, dir, head); err != nil {
		t.Fatalf("a clean checkout at its commit was refused: %v", err)
	}
	if err := VerifyCICheckout(ctx, dir, strings.Repeat("0", 40)); err == nil {
		t.Error("another commit was accepted")
	}
	for _, bad := range []string{"", "HEAD", strings.ToUpper(head), head[:39], head + "0"} {
		if err := VerifyCICheckout(ctx, dir, bad); err == nil {
			t.Errorf("commit %q was accepted", bad)
		}
	}
	other, _ := repo(t, "-other")
	if err := VerifyCICheckout(ctx, other, head); err == nil {
		t.Error("a different checkout was accepted for this commit")
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCICheckout(ctx, sub, head); err == nil {
		t.Error("a subdirectory was accepted as the checkout")
	}
	for _, bad := range []string{"relative/dir", dir + "/../" + filepath.Base(dir), "/nonexistent/x"} {
		if err := VerifyCICheckout(ctx, bad, head); err == nil {
			t.Errorf("path %q was accepted", bad)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "untracked"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCICheckout(ctx, dir, head); err == nil {
		t.Error("an untracked file was accepted")
	}
	if err := os.Remove(filepath.Join(dir, "untracked")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("edited"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCICheckout(ctx, dir, head); err == nil {
		t.Error("a modified file was accepted")
	}
}

// The repository is the agent's. Its configuration must not be able to make
// the daemon run a program while the daemon checks it.
func TestVerifyCICheckoutRunsNoProgramFromTheRepositoryConfig(t *testing.T) {
	dir, head := repo(t)
	marker := filepath.Join(t.TempDir(), "ran")
	hook := filepath.Join(t.TempDir(), "fsm.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "config", "core.fsmonitor", hook)
	gitIn(t, dir, "config", "core.hooksPath", filepath.Dir(hook))
	if err := VerifyCICheckout(context.Background(), dir, head); err != nil {
		t.Fatalf("refused: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the repository's core.fsmonitor ran as the daemon")
	}
}

// The job's directory is the registered workspace's. No request field can
// carry one.
func TestCIJobWorkdirIsTheWorkspacesNeverTheRequests(t *testing.T) {
	w, r := newFakeWorkspace(), &recRunner{}
	w.ws.Workdir = "/srv/ws/other"
	addr := serveCI(t, NewCITools(w, r), callerA)
	if got := codeOf(t, callCI(t, addr, toolCIRun, with(unitReq(), "cwd", "/tmp/evil"))); got != CodeCIRequestSchema {
		t.Fatalf("a request naming a directory: code %q", got)
	}
	callCI(t, addr, toolCIRun, unitReq())
	if r.count() != 1 || r.started[0].Workdir != "/srv/ws/other" {
		t.Fatalf("jobs %+v: the directory must be the workspace's", r.started)
	}
}

// The operator may name the toolchain root through a symlink (macOS keeps /tmp
// and /var behind one); containment is judged on resolved paths.
func TestResolveCIExecutableAcceptsASymlinkedRoot(t *testing.T) {
	root := toolchain(t)
	link := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	exe, f, err := ResolveCIExecutable("go", link, []string{filepath.Join(link, "bin")}, "")
	if err != nil {
		t.Fatalf("a root reached through a symlink was refused: %v", err)
	}
	_ = f.Close()
	if exe.SHA256 != hexSHA("real go") {
		t.Fatalf("resolved %+v", exe)
	}
}
