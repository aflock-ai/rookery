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
	"errors"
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

// toolchain returns a directory (0755) holding bin/go.
func toolchain(t *testing.T) (root string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("cilockd runs no CI on Windows")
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
	exe, err := ResolveCIExecutable("go", t.TempDir(), []string{filepath.Join(root, "bin")})
	if err != nil {
		t.Fatal(err)
	}
	real, _ := filepath.EvalSymlinks(filepath.Join(root, "bin", "go"))
	if exe.Path != real || exe.SHA256 != hexSHA("real go") {
		t.Fatalf("resolved %+v; want the operator's go with digest %s", exe, hexSHA("real go"))
	}
}

// The file recorded is the one execvp would run with the run's PATH and
// working directory: it passes over what it cannot execute and stops at the
// first it can.
func TestResolveCIExecutableFindsWhatTheRunExecutes(t *testing.T) {
	root := toolchain(t)
	bin := filepath.Join(root, "bin")
	first, work := t.TempDir(), t.TempDir()
	writeExe(t, filepath.Join(first, "go"), "not executable", 0o644)
	if err := os.Mkdir(filepath.Join(first, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeExe(t, filepath.Join(bin, "adir"), "adir tool", 0o755)
	writeExe(t, filepath.Join(work, "gradlew"), "wrapper", 0o755)
	writeExe(t, filepath.Join(work, "bin", "go"), "checkout go", 0o755)
	// execute for the group only: the owner running the build may not execute it
	writeExe(t, filepath.Join(first, "grouponly"), "group only", 0o654)
	writeExe(t, filepath.Join(bin, "grouponly"), "owner may run", 0o755)
	// current -> releases/v2, so current/../tool is releases/tool, not ./tool
	writeExe(t, filepath.Join(work, "releases", "tool"), "release tool", 0o755)
	writeExe(t, filepath.Join(work, "releases", "v2", "keep"), "x", 0o644)
	writeExe(t, filepath.Join(work, "tool"), "top-level tool", 0o755)
	if err := os.Symlink(filepath.Join("releases", "v2"), filepath.Join(work, "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(bin, "go"), filepath.Join(first, "golink")); err != nil {
		t.Fatal(err)
	}
	dirs := []string{"relative", first, bin}
	// The kernel says whether this account may execute the group-only file:
	// it is not a program, so a permitted exec fails as a bad format, a
	// refused one as a permission error (root may execute it).
	groupOnly := "owner may run"
	if err := exec.Command(filepath.Join(first, "grouponly")).Run(); !errors.Is(err, os.ErrPermission) { // #nosec G204 -- the test's own file
		groupOnly = "group only"
	}
	for name, tc := range map[string]struct{ argv0, body string }{
		"a bare name passes over a file it cannot execute": {"go", "real go"},
		"a bare name passes over a directory":              {"adir", "adir tool"},
		"a symlink is recorded as the file it reaches":     {"golink", "real go"},
		"a relative path is under the working directory":   {"./gradlew", "wrapper"},
		"a nested relative path too":                       {"bin/go", "checkout go"},
		"a .. after a symlink leaves the symlink's target": {"./current/../tool", "release tool"},
		"execute access is this account's, not any bit's":  {"grouponly", groupOnly},
		"an absolute path is itself":                       {filepath.Join(bin, "go"), "real go"},
	} {
		exe, err := ResolveCIExecutable(tc.argv0, work, dirs)
		if err != nil || exe.SHA256 != hexSHA(tc.body) {
			t.Errorf("%s: %+v, %v", name, exe, err)
		}
	}
	for name, tc := range map[string]struct {
		argv0, work string
		dirs        []string
	}{
		"missing":                    {"nope", work, dirs},
		"empty":                      {"", work, dirs},
		"nul":                        {"go\x00", work, dirs},
		"not executable anywhere":    {"go", work, []string{first}},
		"only a relative PATH entry": {"go", work, []string{"bin"}},
		"a relative working dir":     {"./gradlew", "work", dirs},
	} {
		if exe, err := ResolveCIExecutable(tc.argv0, tc.work, tc.dirs); err == nil {
			t.Errorf("%s: resolved %+v", name, exe)
		}
	}
}

// execvp stops at the first candidate this account may execute, readable or
// not, so that is the one recorded, with no digest when it cannot be read; a
// readable file of the same name later on PATH is never reported instead.
func TestResolveCIExecutableStopsAtAnExecuteOnlyFile(t *testing.T) {
	root := toolchain(t)
	bin := filepath.Join(root, "bin")
	first := t.TempDir()
	xonly := filepath.Join(first, "go")
	writeExe(t, xonly, "execute only", 0o311)
	want := ""
	if f, err := os.Open(xonly); err == nil { // #nosec G304 -- the test's own file; this account may read anything (root)
		_ = f.Close()
		want = hexSHA("execute only")
	}
	real, _ := filepath.EvalSymlinks(xonly)
	exe, err := ResolveCIExecutable("go", t.TempDir(), []string{first, bin})
	if err != nil || exe.Path != real || exe.SHA256 != want {
		t.Fatalf("resolved %+v, %v; want %s with digest %q", exe, err, real, want)
	}
}

// A file over the hash bound is recorded by its path with no digest, so a
// huge or sparse file delays neither the start of a run nor its result.
func TestResolveCIExecutableDoesNotHashPastTheBound(t *testing.T) {
	root := toolchain(t)
	old := maxHashBytes
	maxHashBytes = int64(len("real go")) - 1
	t.Cleanup(func() { maxHashBytes = old })
	exe, err := ResolveCIExecutable("go", t.TempDir(), []string{filepath.Join(root, "bin")})
	if err != nil || exe.Path == "" || exe.SHA256 != "" {
		t.Fatalf("resolved %+v, %v; want the path with no digest", exe, err)
	}
	maxHashBytes = int64(len("real go"))
	if exe, err := ResolveCIExecutable("go", t.TempDir(), []string{filepath.Join(root, "bin")}); err != nil || exe.SHA256 != hexSHA("real go") {
		t.Fatalf("a file exactly at the bound: %+v, %v", exe, err)
	}
}

// D-A8: who could replace the tool is recorded by its path and digest, never
// refused. A Nix or Homebrew toolchain, a group-writable file and a directory
// every account can write all resolve.
func TestResolveCIExecutableRecordsWhatAnotherAccountCouldReplace(t *testing.T) {
	root := toolchain(t)
	bin := filepath.Join(root, "bin")
	writeExe(t, filepath.Join(bin, "gw"), "group writable", 0o775)
	writeExe(t, filepath.Join(bin, "ro"), "read-only in a writable directory", 0o555)
	if err := os.Chmod(bin, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o777); err != nil {
		t.Fatal(err)
	}
	for argv0, body := range map[string]string{"gw": "group writable", "ro": "read-only in a writable directory", "go": "real go"} {
		if exe, err := ResolveCIExecutable(argv0, t.TempDir(), []string{bin}); err != nil || exe.SHA256 != hexSHA(body) {
			t.Errorf("%s: %+v, %v", argv0, exe, err)
		}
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
