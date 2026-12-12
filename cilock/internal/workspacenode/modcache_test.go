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

package workspacenode

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/boxstep"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

func mcRun(t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	c := exec.Command(name, args...)
	c.Dir = dir
	c.Env = append(os.Environ(), env...)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// fileProxy is a GOPROXY directory serving example.com/dep v1.0.0.
func fileProxy(t *testing.T) string {
	t.Helper()
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module example.com/dep\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "dep.go"), []byte("package dep\n\nfunc V() int { return 7 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := t.TempDir()
	v := filepath.Join(proxy, "example.com", "dep", "@v")
	if err := os.MkdirAll(v, 0o700); err != nil {
		t.Fatal(err)
	}
	stage := t.TempDir()
	inZip := filepath.Join(stage, "example.com", "dep@v1.0.0")
	if err := os.MkdirAll(inZip, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"go.mod", "dep.go"} {
		b, _ := os.ReadFile(filepath.Join(src, f))
		if err := os.WriteFile(filepath.Join(inZip, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mcRun(t, stage, nil, "zip", "-q", "-r", "-D", filepath.Join(v, "v1.0.0.zip"), "example.com/dep@v1.0.0")
	modb, _ := os.ReadFile(filepath.Join(src, "go.mod"))
	for name, body := range map[string]string{"list": "v1.0.0\n", "v1.0.0.info": `{"Version":"v1.0.0"}`, "v1.0.0.mod": string(modb)} {
		if err := os.WriteFile(filepath.Join(v, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return "file://" + proxy
}

// The node fills the cache for the grant's commit from the network (here a
// file proxy), checked against the commit's go.sum; the box then builds a
// module that needs the dependency with GOPROXY=off from the cache, which it
// cannot write (C6H-D15).
func TestModCacheFillsWhatTheBoxBuildsWithoutANetwork(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	repo := t.TempDir()
	mcRun(t, repo, nil, "git", "init", "-q")
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n\nimport \"example.com/dep\"\n\nfunc main() { println(dep.V()) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	genCache := t.TempDir()
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", genCache).Run() })
	gen := []string{"HOME=" + quietHome(t), "GOPROXY=" + proxy, "GOSUMDB=off", "GOFLAGS=-mod=mod", "GOMODCACHE=" + genCache, "GOWORK=off", "GOTOOLCHAIN=local", "GOTELEMETRY=off"}
	mcRun(t, repo, gen, goBin, "mod", "tidy")
	env := []string{"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=gc.auto", "GIT_CONFIG_VALUE_0=0", "GIT_CONFIG_KEY_1=maintenance.auto", "GIT_CONFIG_VALUE_1=false"} // no detached gc writing after the test
	mcRun(t, repo, env, "git", "add", ".")
	mcRun(t, repo, env, "git", "commit", "-q", "-m", "app")
	sha := mcRun(t, repo, nil, "git", "rev-parse", "HEAD")

	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	visible, failed, err := m.Fill(context.Background(), sha)
	if err != nil || len(failed) > 0 || visible == "" {
		t.Fatal(visible, failed, err)
	}
	// As the box sees it: read-only (ProtectSystem=strict on the node). A
	// process that writes through mode bits (root, CAP_DAC_OVERRIDE) proves
	// nothing here, so the probe decides, not the uid.
	mcRun(t, "", nil, "chmod", "-R", "a-w", visible)
	if err := os.WriteFile(filepath.Join(visible, "planted"), nil, 0o600); err == nil && !writesThroughModes(t) {
		t.Fatal("wrote into the module cache")
	}
	var got []string
	b := boxstep.Box{Workspace: t.TempDir(), Tmp: t.TempDir(), Cilock: "/c",
		Environ: []string{"CILOCK_LAUNCH_ID=l1"},
		Exec:    func(_, _ string, _, e []string) error { got = e; return nil }}
	p := boxstep.Plan{Sha: sha, Step: "build", Argv: []string{"/nix/store/x-go/bin/go"}, BinDir: "/nix/store/x-go/bin",
		Nonce: strings.Repeat("a", 32), Repo: repo, ModCache: visible}
	if err := b.Run(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	var boxEnv []string
	for _, kv := range got {
		if strings.HasPrefix(kv, "GO") || strings.HasPrefix(kv, "HOME=") {
			boxEnv = append(boxEnv, kv)
		}
	}
	for _, want := range []string{"GOMODCACHE=" + visible, "GOPROXY=off"} {
		found := false
		for _, kv := range boxEnv {
			found = found || kv == want
		}
		if !found {
			t.Fatalf("the box's environment %q lacks %s", boxEnv, want)
		}
	}
	src := filepath.Join(b.Tmp, "src")
	out := mcRun(t, src, append(boxEnv, "HOME="+quietHome(t), "GOWORK=off", "GOTOOLCHAIN=local", "GOFLAGS=", "GOSUMDB=off", "GOTELEMETRY=off"), goBin, "run", ".")
	if out != "7" {
		t.Fatalf("the built program printed %q", out)
	}
}

// A commit whose go.sum does not match what the proxy serves never fills the
// cache: the node refuses it, and nothing is launched.
func TestModCacheRefusesAGoSumMismatch(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	repo := t.TempDir()
	mcRun(t, repo, nil, "git", "init", "-q")
	files := map[string]string{
		"go.mod":  "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"go.sum":  "example.com/dep v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nexample.com/dep v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		"main.go": "package main\n\nimport _ \"example.com/dep\"\n\nfunc main() {}\n",
	}
	for f, body := range files {
		if err := os.WriteFile(filepath.Join(repo, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=gc.auto", "GIT_CONFIG_VALUE_0=0", "GIT_CONFIG_KEY_1=maintenance.auto", "GIT_CONFIG_VALUE_1=false"} // no detached gc writing after the test
	mcRun(t, repo, env, "git", "add", ".")
	mcRun(t, repo, env, "git", "commit", "-q", "-m", "app")
	sha := mcRun(t, repo, nil, "git", "rev-parse", "HEAD")
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	_, failed, err := m.Fill(context.Background(), sha)
	if err != nil || len(failed) == 0 {
		t.Fatalf("a go.sum mismatch: failed %v err %v, want the module named", failed, err)
	}
	// go refused the mismatching module, so it is not in the cache: the box
	// cannot build from it, and fails visibly, offline.
	if entries, _ := filepath.Glob(filepath.Join(cache, "*", "example.com", "dep@*")); len(entries) > 0 {
		t.Fatalf("a module that did not match go.sum is in the cache: %v", entries)
	}
}

// quietHome is a HOME whose Go telemetry is off, so no detached uploader
// writes into the test's directories after go exits.
func quietHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "go", "telemetry")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mode"), []byte("off"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

// The download never takes direction from the commit or the node's own Go
// settings: a fixed proxy with no direct fallback, git off and reading no
// configuration, and a HOME of the node's own.
func TestModCacheDownloadEnvironmentIsFixed(t *testing.T) {
	t.Setenv("GOPRIVATE", "corp.example")
	t.Setenv("GONOSUMDB", "corp.example")
	t.Setenv("GOFLAGS", "-insecure")
	env := fillEnv("/h", "/c", DefaultProxy, DefaultSumDB, "")
	for _, want := range []string{"GOPROXY=" + DefaultProxy, "GOSUMDB=" + DefaultSumDB, "GOVCS=*:off", "HOME=/h", "GIT_CONFIG_GLOBAL=" + os.DevNull} {
		found := false
		for _, kv := range env {
			found = found || kv == want
		}
		if !found {
			t.Errorf("the download environment lacks %s: %q", want, env)
		}
	}
	for _, kv := range env {
		if strings.Contains(kv, "direct") || strings.HasPrefix(kv, "GOPRIVATE=") || strings.HasPrefix(kv, "GONOSUMDB=") || strings.HasPrefix(kv, "GOINSECURE=") {
			t.Errorf("the download environment carries %s", kv)
		}
	}
}

// The node's checkout root is searchable by all and git keeps what it
// writes readable (core.sharedRepository=0644): cilockd is not in the
// agent's group, so the agent reads through others' bits under a parent only
// its group can search.
func TestSharedCheckoutIsReadable(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	if err := sharedCheckout(context.Background(), repo); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(repo)
	if err != nil || fi.Mode().Perm() != 0o750 {
		t.Fatalf("checkout root %v %v, want 0750", fi.Mode(), err)
	}
	out, err := exec.Command("git", "-C", repo, "config", "core.sharedRepository").Output()
	if err != nil || strings.TrimSpace(string(out)) != "0644" {
		t.Fatalf("core.sharedRepository %q %v", out, err)
	}
}

// commitApp commits files into a fresh repository and returns it and the sha.
func commitApp(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	repo := t.TempDir()
	mcRun(t, repo, nil, "git", "init", "-q")
	for f, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(repo, f)), 0o700); err != nil {
			t.Fatal(err)
		}
		if target, ok := strings.CutPrefix(body, "-> "); ok { // a symbolic link
			if err := os.Symlink(target, filepath.Join(repo, f)); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(filepath.Join(repo, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=gc.auto", "GIT_CONFIG_VALUE_0=0", "GIT_CONFIG_KEY_1=maintenance.auto", "GIT_CONFIG_VALUE_1=false"}
	mcRun(t, repo, env, "git", "add", ".")
	mcRun(t, repo, env, "git", "commit", "-q", "-m", "app")
	return repo, mcRun(t, repo, nil, "git", "rev-parse", "HEAD")
}

const badSum = "example.com/dep v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nexample.com/dep v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"

// A commit cannot hide a module from the fill with export-ignore: the node
// reads every file the commit holds, as the box will, so the bad go.sum is
// still refused.
func TestModCacheSeesWhatExportIgnoreHides(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	repo, sha := commitApp(t, map[string]string{
		".gitattributes": "hidden/go.mod export-ignore\nhidden/go.sum export-ignore\n",
		"hidden/go.mod":  "module example.com/hidden\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"hidden/go.sum":  badSum,
		"hidden/main.go": "package main\n\nimport _ \"example.com/dep\"\n\nfunc main() {}\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	if _, failed, err := m.Fill(context.Background(), sha); err != nil || len(failed) == 0 || !strings.HasPrefix(failed[0], "hidden: ") {
		t.Fatalf("export-ignore hid a module with a bad go.sum from the fill: %v %v", failed, err)
	}
}

// A module that needs a sibling at an unpublished version through the
// commit's go.work: go still asks the proxy for that version while it loads
// the graph, so that module is not filled; the fill names it, go's reason
// goes to the node's log, and the step runs and builds offline (C6H-D15).
func TestModCacheFailsVisiblyOnAnUnpublishedWorkspaceSibling(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	repo, sha := commitApp(t, map[string]string{
		"go.work":  "go 1.21\n\nuse (\n\t./a\n\t./b\n)\n",
		"a/go.mod": "module example.com/a\n\ngo 1.21\n\nrequire (\n\texample.com/b v0.0.0-unpublished\n\texample.com/dep v1.0.0\n)\n",
		"a/a.go":   "package a\n\nimport (\n\t_ \"example.com/b\"\n\t_ \"example.com/dep\"\n)\n",
		"b/go.mod": "module example.com/b\n\ngo 1.21\n",
		"b/b.go":   "package b\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	var log strings.Builder
	m, d := fillFor(t, repo, cache, goBin, proxy, "off")
	d.Log = &log
	_, failed, err := m.Fill(context.Background(), sha)
	if err != nil || len(failed) == 0 || !strings.HasPrefix(failed[0], "a: go list") {
		t.Fatalf("got %v %v (log %q), want module a named", failed, err, log.String())
	}
}

// A fill that passes its budget hands over nothing and leaves nothing.
func TestModCacheStopsAFillThatPassesItsBudget(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	old := watchEvery
	watchEvery = time.Millisecond
	t.Cleanup(func() { watchEvery = old })
	proxy := fileProxy(t)
	repo, sha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, d := fillFor(t, repo, cache, goBin, proxy, "off")
	d.Budget = 150
	got, failed, err := m.Fill(context.Background(), sha)
	if err != nil || got != "" || !strings.Contains(strings.Join(failed, " "), "budget") {
		t.Fatalf("got %q %v %v, want the fill stopped at its budget", got, failed, err)
	}
	if entries, _ := os.ReadDir(cache); len(entries) != 0 {
		t.Fatalf("a fill over its budget left %v", entries)
	}
}

// A fill killed mid-way (here its go blocks after writing into the cache,
// and the fill's context ends) hands over nothing and leaves nothing.
func TestModCacheKilledFillLeavesNothing(t *testing.T) {
	repo, sha := commitApp(t, map[string]string{"go.mod": "module example.com/app\n\ngo 1.21\n", "app.go": "package app\n"})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	fake := filepath.Join(t.TempDir(), "go")
	script := "#!/bin/sh\nif [ \"$1\" = env ]; then echo; exit 0; fi\necho partial > \"$GOMODCACHE/partial\"\nexec sleep 600\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil { // #nosec G306 -- a test tool
		t.Fatal(err)
	}
	m, _ := fillFor(t, repo, cache, fake, "off", "off")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if got, _, err := m.Fill(ctx, sha); err == nil || got != "" {
		t.Fatalf("a killed fill: %q %v", got, err)
	}
	if entries, _ := os.ReadDir(cache); len(entries) != 0 {
		t.Fatalf("a killed fill left %v", entries)
	}
}

// go's own output reaches neither the error a fill returns nor the node's
// log: it can quote a file go read as cilockd (here a go.mod go cannot
// parse; on a node, a credential a commit's replace or go.work pointed at).
func TestModCacheNeverReturnsGosOwnOutput(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	repo, sha := commitApp(t, map[string]string{"go.mod": "NODE-PRIVATE-SECRET\n", "m.go": "package app\n"})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	var log strings.Builder
	m, d := fillFor(t, repo, cache, goBin, "off", "off")
	d.Log = &log
	_, failed, err := m.Fill(context.Background(), sha)
	if err != nil || len(failed) == 0 {
		t.Fatalf("got %v %v, want the module named", failed, err)
	}
	if strings.Contains(failed[0], "NODE-PRIVATE-SECRET") {
		t.Fatalf("the fill returned go's quote of a file: %q", failed[0])
	}
	if strings.Contains(log.String(), "NODE-PRIVATE-SECRET") || !strings.Contains(log.String(), "exit status") {
		t.Fatalf("the node's log must name the failed go run and never quote what go read: %q", log.String())
	}
}

// The download environment leaves -mod to go's default, so a module that
// vendors builds from its vendor tree as in the box, never asking the proxy.
func TestModCacheKeepsGosDefaultModMode(t *testing.T) {
	for _, kv := range fillEnv("/h", "/c", DefaultProxy, DefaultSumDB, "") {
		if strings.HasPrefix(kv, "GOFLAGS=") {
			t.Fatalf("the download sets %s", kv)
		}
	}
}

// A dependency only a tagged test imports is filled: go mod download fetches
// the whole build list, so a step running go test -tags=integration finds it
// offline.
func TestModCacheFillsATaggedTestsDependency(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	gen := t.TempDir()
	genCache := t.TempDir()
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", genCache).Run() })
	files := map[string]string{
		"go.mod":          "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go":          "package app\n",
		"app_int_test.go": "//go:build integration\n\npackage app\n\nimport _ \"example.com/dep\"\n",
	}
	for f, body := range files {
		if err := os.WriteFile(filepath.Join(gen, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mcRun(t, gen, []string{"HOME=" + quietHome(t), "GOPROXY=" + proxy, "GOSUMDB=off", "GOFLAGS=-mod=mod", "GOMODCACHE=" + genCache, "GOWORK=off", "GOTOOLCHAIN=local"}, goBin, "mod", "tidy", "-e")
	sum, _ := os.ReadFile(filepath.Join(gen, "go.sum"))
	files["go.sum"] = string(sum)
	repo, sha := commitApp(t, files)
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	got, failed, err := m.Fill(context.Background(), sha)
	if err != nil || len(failed) > 0 || got == "" {
		t.Fatal(got, failed, err)
	}
	if entries, _ := filepath.Glob(filepath.Join(got, "example.com", "dep@v1.0.0")); len(entries) != 1 {
		t.Fatal("the tagged test's dependency was not filled")
	}
}

// A commit with more go.mod files than the fill takes is skipped, named, and
// the step still runs.
func TestModCacheSkipsACommitWithTooManyModules(t *testing.T) {
	files := map[string]string{}
	for i := 0; i <= maxModules; i++ {
		files[filepath.Join("m", strconv.Itoa(i), "go.mod")] = "module example.com/m" + strconv.Itoa(i) + "\n"
	}
	repo, sha := commitApp(t, files)
	m, _ := fillFor(t, repo, filepath.Join(t.TempDir(), "c"), "/nonexistent/go", "off", "off")
	_, failed, err := m.Fill(context.Background(), sha)
	if err != nil || len(failed) != 1 || !strings.Contains(failed[0], "nothing was fetched") {
		t.Fatalf("got %v %v", failed, err)
	}
}

// A commit's #cgo directives never run anything on the host (go list and go
// mod download do not evaluate them today, measured on go 1.27; CGO_ENABLED=0
// keeps it so whatever a later go does): the fill runs
// go with CGO_ENABLED=0, so a pkg-config or C compiler on the node's PATH is
// never invoked with commit-chosen flags, and the fill still succeeds.
func TestModCacheRunsNoCgoToolForACommit(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	tools := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	for _, tool := range []string{"pkg-config", "cc", "gcc", "clang"} {
		script := "#!/bin/sh\necho " + tool + " \"$@\" >> " + marker + "\nexit 1\n"
		if err := os.WriteFile(filepath.Join(tools, tool), []byte(script), 0o700); err != nil { // #nosec G306 -- a test tool
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	repo, sha := commitApp(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n",
		"cgo.go": "package app\n\n// #cgo pkg-config: x\n// #cgo CFLAGS: -fplugin=/tmp/evil.so\nimport \"C\"\n",
		"app.go": "package app\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, "off", "off")
	if _, failed, err := m.Fill(context.Background(), sha); err != nil {
		t.Fatalf("the fill: %v %v", failed, err)
	}
	if b, err := os.ReadFile(marker); err == nil {
		t.Fatalf("the fill ran a cgo tool on the host: %s", b)
	}
	env := fillEnv("/h", "/c", DefaultProxy, DefaultSumDB, "")
	for _, want := range []string{"CGO_ENABLED=0", "GOPATH=/h/gopath"} {
		if !slices.Contains(env, want) {
			t.Errorf("the download environment lacks %s", want)
		}
	}
}

// fillFor is a ModCache whose fill runs in process (on a node, in
// pushgate-fill.service), with the Download it runs, for a test to adjust.
func fillFor(t *testing.T, repo, cache, goBin, proxy, sumdb string) (*ModCache, *Download) {
	t.Helper()
	fill := t.TempDir()
	if err := os.MkdirAll(cache, 0o750); err != nil { // setup's parent of every launch's cache
		t.Fatal(err)
	}
	d := &Download{Tree: filepath.Join(fill, "tree"), Request: filepath.Join(fill, "request.json"), Cache: cache,
		Out: t.TempDir(), Go: goBin, Proxy: proxy, SumDB: sumdb}
	m := &ModCache{Repo: repo, Tree: d.Tree, Request: d.Request, Out: d.Out, Dir: cache,
		Run: func(ctx context.Context) error { return d.Run(ctx) }}
	return m, d
}

// A result that is not this request's (an earlier fill's) is never read as
// this one's.
func TestModCacheRefusesAnEarlierResult(t *testing.T) {
	repo, sha := commitApp(t, map[string]string{"go.mod": "module example.com/app\n"})
	m, _ := fillFor(t, repo, filepath.Join(t.TempDir(), "c"), "/nonexistent/go", "off", "off")
	if err := os.WriteFile(filepath.Join(m.Out, ResultName), []byte(`{"nonce":"old","failed":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m.Run = func(context.Context) error { return nil } // a fill that wrote nothing new
	if _, _, err := m.Fill(context.Background(), sha); err == nil {
		t.Fatal("an earlier fill's result was read as this one's")
	}
}

// The request the fill reads is the fill's group's whatever cilockd's umask.
func TestModCacheRequestIsGroupReadable(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	repo, sha := commitApp(t, map[string]string{"go.mod": "module example.com/app\n"})
	m, _ := fillFor(t, repo, filepath.Join(t.TempDir(), "c"), "/nonexistent/go", "off", "off")
	m.Run = func(context.Context) error {
		fi, err := os.Stat(m.Request)
		if err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("the request is %v %v, want 0640", fi, err)
		}
		return errors.New("stop here")
	}
	_, _, _ = m.Fill(context.Background(), sha)
}

// tidyApp commits files plus the go.sum go mod tidy makes for them against
// proxy.
func tidyApp(t *testing.T, goBin, proxy string, files map[string]string) (string, string) {
	t.Helper()
	gen := t.TempDir()
	genCache := t.TempDir()
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", genCache).Run() })
	for f, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(gen, f)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gen, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mcRun(t, gen, []string{"HOME=" + quietHome(t), "GOPROXY=" + proxy, "GOSUMDB=off", "GOFLAGS=-mod=mod", "GOMODCACHE=" + genCache, "GOWORK=off", "GOTOOLCHAIN=local"}, goBin, "mod", "tidy")
	sum, err := os.ReadFile(filepath.Join(gen, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{"go.sum": string(sum)}
	for f, body := range files {
		out[f] = body
	}
	return commitApp(t, out)
}

// A checkout cancelled while git held its index lock leaves nothing the
// next checkout trips on.
func TestModCacheCheckoutLeavesNoIndexBehind(t *testing.T) {
	repo, sha := commitApp(t, map[string]string{"go.mod": "module example.com/app\n"})
	m, _ := fillFor(t, repo, filepath.Join(t.TempDir(), "c"), "/nonexistent/go", "off", "off")
	if err := m.extract(context.Background(), sha, m.Tree); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Dir(m.Tree))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "index-") {
			t.Fatalf("the checkout left %s behind", e.Name())
		}
	}
}

// The tree is removed once the fill has run, whatever happened.
func TestModCacheRemovesTheTreeAfterTheFill(t *testing.T) {
	repo, sha := commitApp(t, map[string]string{"go.mod": "module example.com/app\n"})
	m, _ := fillFor(t, repo, filepath.Join(t.TempDir(), "c"), "/nonexistent/go", "off", "off")
	m.Run = func(context.Context) error { return errors.New("the fill failed") }
	if _, _, err := m.Fill(context.Background(), sha); err == nil {
		t.Fatal("a failed fill was a success")
	}
	if _, err := os.Stat(m.Tree); !os.IsNotExist(err) {
		t.Fatal("the tree outlived the fill")
	}
}

// A vendored module fetches nothing: its module paths, private ones
// included, never reach the proxy. The proxy here records every request.
func TestModCacheFetchesNothingForAVendoredModule(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	var mu sync.Mutex
	var asked []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(proxy.Close)
	repo, sha := commitApp(t, map[string]string{
		"go.mod":                           "module example.com/app\n\ngo 1.21\n\nrequire corp.example/private v1.0.0\n",
		"app.go":                           "package app\n\nimport _ \"corp.example/private\"\n",
		"vendor/modules.txt":               "# corp.example/private v1.0.0\n## explicit\ncorp.example/private\n",
		"vendor/corp.example/private/p.go": "package private\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy.URL, "off")
	if _, _, err := m.Fill(context.Background(), sha); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range asked {
		if strings.Contains(p, "corp.example") {
			t.Fatalf("the fill asked the proxy for a vendored private module: %q", asked)
		}
	}
}

// recordingProxy answers 404 to everything and records every request path.
func recordingProxy(t *testing.T) (url string, asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string{}, paths...)
	}
}

// In workspace mode go reads the vendor directory beside go.work: a
// workspace that vendors there fetches nothing, so a private path it vendors
// never reaches the proxy.
func TestModCacheWorkspaceVendorFetchesNothing(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	proxy, asked := recordingProxy(t)
	repo, sha := commitApp(t, map[string]string{
		"go.work":                          "go 1.21\n\nuse ./app\n",
		"app/go.mod":                       "module example.com/app\n\ngo 1.21\n\nrequire corp.example/private v1.0.0\n",
		"app/app.go":                       "package app\n\nimport _ \"corp.example/private\"\n",
		"vendor/modules.txt":               "## workspace\n# corp.example/private v1.0.0\n## explicit; go 1.21\ncorp.example/private\n",
		"vendor/corp.example/private/p.go": "package private\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	if _, _, err := m.Fill(context.Background(), sha); err != nil {
		t.Fatal(err)
	}
	for _, p := range asked() {
		if strings.Contains(p, "corp.example") {
			t.Fatalf("the fill asked the proxy for a workspace-vendored private module: %q", asked())
		}
	}
}

// In workspace mode a module's own vendor directory is not what go builds
// from: the fill does not skip it, it fetches what the workspace build needs.
func TestModCacheModuleVendorInAWorkspaceIsFetched(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	proxy, asked := recordingProxy(t)
	repo, sha := commitApp(t, map[string]string{
		"go.work":                           "go 1.21\n\nuse ./app\n",
		"app/go.mod":                        "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app/app.go":                        "package app\n\nimport _ \"example.com/dep\"\n",
		"app/vendor/modules.txt":            "# example.com/dep v1.0.0\n## explicit\nexample.com/dep\n",
		"app/vendor/example.com/dep/dep.go": "package dep\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	if _, _, err := m.Fill(context.Background(), sha); err != nil {
		t.Fatal(err)
	}
	fetched := false
	for _, p := range asked() {
		fetched = fetched || strings.Contains(p, "example.com/dep")
	}
	if !fetched {
		t.Fatalf("the fill skipped a workspace module for its own vendor directory: %q", asked())
	}
}

// A module whose go mod download fails but whose go list succeeds is named:
// a tagged build may miss a module offline, and the run's output says why.
func TestModCacheReportsAPartialFill(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	repo, sha := commitApp(t, map[string]string{
		"go.work":  "go 1.21\n\nuse (\n\t./a\n\t./b\n)\n",
		"a/go.mod": "module example.com/a\n\ngo 1.21\n\nrequire example.com/b v0.0.0-unpublished\n",
		"a/a.go":   "package a\n\nimport _ \"example.com/b\"\n",
		"b/go.mod": "module example.com/b\n\ngo 1.21\n",
		"b/b.go":   "package b\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	_, failed, err := m.Fill(context.Background(), sha)
	if err != nil || !strings.Contains(strings.Join(failed, " "), "filled only what default builds and tests need") {
		t.Fatalf("got %v %v, want the partial fill named", failed, err)
	}
}

// A root go.work beside a plain go mod vendor tree (no workspace marker) is
// not a vendored workspace build: the fill fetches what it needs.
func TestModCacheWorkspaceBesideAModuleVendorTreeIsFetched(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	proxy, asked := recordingProxy(t)
	repo, sha := commitApp(t, map[string]string{
		"go.work":                       "go 1.21\n\nuse .\n",
		"go.mod":                        "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go":                        "package app\n\nimport _ \"example.com/dep\"\n",
		"vendor/modules.txt":            "# example.com/dep v1.0.0\n## explicit\nexample.com/dep\n",
		"vendor/example.com/dep/dep.go": "package dep\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	if _, _, err := m.Fill(context.Background(), sha); err != nil {
		t.Fatal(err)
	}
	fetched := false
	for _, p := range asked() {
		fetched = fetched || strings.Contains(p, "example.com/dep")
	}
	if !fetched {
		t.Fatalf("the fill took a plain vendor tree beside go.work for workspace vendoring: %q", asked())
	}
}

// planCache runs one box step at sha with m's fill and returns the cache
// path its plan names and whether that path still existed when the box
// ended (the launcher's end is sent only once the plan is written).
func planCache(t *testing.T, m *ModCache, sha string) string {
	t.Helper()
	l := &fakeLauncher{end: make(chan *nodeevidence.LaunchEnded, 1)}
	pr := prepared("")
	pr.Record.Sha = sha
	b, dir := boxRun(t, fakeJob{pr: pr}, l)
	b.ModCache = m
	l.end <- &nodeevidence.LaunchEnded{Collections: []string{"gitoid:c1"}}
	if _, err := b.Run(context.Background(), dir, []string{"go"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	return l.plan.ModCache
}

// A fill that fetched no module (a commit with nothing to download, or
// every download failed) hands over nothing: the step gets its own writable
// cold cache, never an empty read-only one.
func TestModCacheEmptyFillIsNotVerified(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	for name, commit := range map[string]func() (string, string){
		"no go.mod": func() (string, string) { return commitApp(t, map[string]string{"README": "nothing to build\n"}) },
		"no dependency": func() (string, string) {
			return commitApp(t, map[string]string{"go.mod": "module example.com/app\n\ngo 1.21\n", "app.go": "package app\n"})
		},
		"every download failed": func() (string, string) {
			return tidyApp(t, goBin, proxy, map[string]string{
				"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
				"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo, sha := commit()
			cache := filepath.Join(t.TempDir(), "modcache")
			t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
			m, _ := fillFor(t, repo, cache, goBin, "file://"+t.TempDir(), "off") // an empty proxy
			got, _, err := m.Fill(context.Background(), sha)
			if err != nil || got != "" {
				t.Fatalf("a fill that fetched no module handed over %q (%v)", got, err)
			}
			if entries, _ := os.ReadDir(cache); len(entries) != 0 {
				t.Fatalf("it left %v", entries)
			}
		})
	}
}

// A module that vendors but declares a go version before 1.14 does not
// build from its vendor tree by default, so its modules are fetched.
func TestAutoVendorFollowsTheGoVersion(t *testing.T) {
	dir := t.TempDir()
	for body, want := range map[string]bool{
		"module m\n\ngo 1.13\n":   false,
		"module m\n\ngo 1.14\n":   true,
		"module m\n\ngo 1.21.0\n": true,
		"module m\n":              true, // no go line: go 1.16
		"not a go.mod (":          false,
	} {
		p := filepath.Join(dir, "go.mod")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := autoVendor(p); got != want {
			t.Errorf("%q: autoVendor %v, want %v", body, got, want)
		}
	}
}

// A test fixture's go.sum (under testdata) governs no module the fill
// fetches: a mismatching fixture does not withhold the real build's cache.
func TestModCacheIgnoresATestdataGoSum(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	repo, sha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod":                   "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go":                   "package app\n\nimport _ \"example.com/dep\"\n",
		"testdata/mismatch/go.sum": badSum,
		"testdata/mismatch/go.mod": "module example.com/fixture\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	if got, failed, err := m.Fill(context.Background(), sha); err != nil || got == "" {
		t.Fatalf("a testdata go.sum withheld the cache: %v %v", failed, err)
	}
}

// A vendor link (written as a plain file by the checkout) is ambiguous: the
// fill fetches nothing, so the private paths the linked tree vendors never
// reach the proxy.
func TestModCacheFetchesNothingThroughAVendorLink(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	url, asked := recordingProxy(t)
	repo, sha := commitApp(t, map[string]string{
		"go.mod":                         "module example.com/app\n\ngo 1.21\n\nrequire corp.example/private v1.0.0\n",
		"app.go":                         "package app\n\nimport _ \"corp.example/private\"\n",
		"third_party/vendor/modules.txt": "# corp.example/private v1.0.0\n## explicit\ncorp.example/private\n",
		"third_party/vendor/corp.example/private/p.go": "package private\n",
		"vendor": "-> third_party/vendor",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, url, "off")
	if _, _, err := m.Fill(context.Background(), sha); err != nil {
		t.Fatal(err)
	}
	for _, p := range asked() {
		if strings.Contains(p, "corp.example") {
			t.Fatalf("the fill asked the proxy for a module a linked vendor tree holds: %q", asked())
		}
	}
}

// Each launch gets a cache of its own (C6H-D18): a fresh directory under the
// parent, verified, then readable by its group (the agent's, through the
// setgid parent) and by no one else, handed to the box; removed once the box
// has ended. A later fill starts by removing whatever an earlier launch
// left, and never sees another launch's modules.
func TestModCacheIsTheLaunchsOwn(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	repo, sha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	first, failed, err := m.Fill(context.Background(), sha)
	if err != nil || len(failed) > 0 || filepath.Dir(first) != cache {
		t.Fatalf("a fill: %q %v %v", first, failed, err)
	}
	if err := filepath.WalkDir(first, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err == nil && (fi.Mode().Perm()&0o040 == 0 || fi.Mode().Perm()&0o027 != 0) {
			t.Errorf("%s is %v: want group read, no group write, nothing for others", p, fi.Mode())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(first); err != nil || fi.Mode().Perm() != 0o750 {
		t.Fatalf("the launch's cache is %v %v, want 0750", fi, err)
	}
	if gid, err := groupOf(cache); err != nil {
		t.Fatal(err)
	} else if p, err := foreignGroup(first, gid); err != nil || p != "" {
		t.Fatalf("%q is outside the parent's group (%v)", p, err)
	}
	// The next launch's fill: a new directory, and the first is gone.
	second, _, err := m.Fill(context.Background(), sha)
	if err != nil || second == "" || second == first {
		t.Fatalf("a second fill: %q %v", second, err)
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatal("an earlier launch's cache outlived the next fill")
	}
	// Clean: nothing is left.
	if err := m.Clean(context.Background()); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(cache); len(entries) != 0 {
		t.Fatalf("Clean left %v", entries)
	}
	// Through a box run: the plan names the launch's cache, and the run
	// leaves none behind, however it ended.
	if got := planCache(t, m, sha); got == "" || filepath.Dir(got) != cache {
		t.Fatalf("the plan names %q", got)
	}
	if entries, _ := os.ReadDir(cache); len(entries) != 0 {
		t.Fatalf("the box run left %v", entries)
	}
}

// Every module in a launch's cache matches this grant's sum files: a module
// they do not record, record with another hash, or whose source no longer
// matches, fails the cache, as does a go.mod whose recorded hash differs.
func TestVerifyChecksEveryModuleAgainstThisGrantsSums(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	repo, sha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	})
	sum := mcRun(t, repo, nil, "git", "show", sha+":go.sum") + "\n"
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	got, _, err := m.Fill(context.Background(), sha)
	if err != nil || got == "" {
		t.Fatal(err)
	}
	sums := func(body string) []claim {
		p := filepath.Join(t.TempDir(), "go.sum")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return []claim{{files: []string{p}, dirs: map[string]bool{filepath.Join(got, "example.com", "dep@v1.0.0"): true}}}
	}
	zipLine, modLine := "", ""
	for _, l := range strings.Split(sum, "\n") {
		if strings.Contains(l, "/go.mod ") {
			modLine = l
		} else if l != "" {
			zipLine = l
		}
	}
	other := "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for name, tc := range map[string]struct {
		sum  string
		pass bool
	}{
		"this grant's go.sum":         {sum, true},
		"the module not recorded":     {modLine + "\n", false},
		"another hash for it":         {"example.com/dep v1.0.0 " + other + "\n" + modLine + "\n", false},
		"two hashes that disagree":    {sum + "example.com/dep v1.0.0 " + other + "\n", false},
		"another hash for its go.mod": {zipLine + "\nexample.com/dep v1.0.0/go.mod " + other + "\n", false},
	} {
		bad, ok, err := verify(got, sums(tc.sum))
		if err != nil || (len(bad) == 0 && ok == 1) != tc.pass {
			t.Errorf("%s: bad %v ok %d %v, want pass=%v", name, bad, ok, err, tc.pass)
		}
	}
	// Source changed after go extracted it (the disk) fails too.
	src := filepath.Join(got, "example.com", "dep@v1.0.0", "dep.go")
	mcRun(t, "", nil, "chmod", "-R", "u+w", got)
	if err := os.WriteFile(src, []byte("package dep\n\nfunc V() int { return 666 }\n"), 0o644); err != nil { // #nosec G306 -- the damage under test
		t.Fatal(err)
	}
	if bad, _, err := verify(got, sums(sum)); err != nil || len(bad) != 1 {
		t.Fatalf("damaged source: %v %v", bad, err)
	}
}

// A toolchain in the launch's cache (a commit that requires
// golang.org/toolchain itself) fails it: only the fill's own toolchain
// cache holds those, and go rewrites one after extracting it, so its hash
// never verifies.
func TestVerifyRefusesAToolchain(t *testing.T) {
	cache := t.TempDir()
	tc := filepath.Join(cache, "golang.org", "toolchain@v0.0.1-go1.99.0.linux-amd64")
	if err := os.MkdirAll(filepath.Join(tc, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tc, "bin", "go"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(sum, []byte("golang.org/toolchain v0.0.1-go1.99.0.linux-amd64 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad, ok, err := verify(cache, []claim{{files: []string{sum}, dirs: map[string]bool{tc: true}}})
	if err != nil || len(bad) != 1 || ok != 0 {
		t.Fatalf("a toolchain in the launch's cache: bad %v ok %d %v, want it refused", bad, ok, err)
	}
}

// A module no fetch claims (something put it in the cache that go's own
// account of what it fetched does not name) fails the cache.
func TestVerifyRefusesAnUnclaimedModule(t *testing.T) {
	cache := t.TempDir()
	m := filepath.Join(cache, "example.com", "x@v1.0.0")
	if err := os.MkdirAll(m, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m, "go.mod"), []byte("module example.com/x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := dirhash.HashDir(m, "example.com/x@v1.0.0", dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	sum := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(sum, []byte("example.com/x v1.0.0 "+h+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if bad, ok, err := verify(cache, []claim{{files: []string{sum}, dirs: map[string]bool{}}}); err != nil || len(bad) != 1 || ok != 0 {
		t.Fatalf("unclaimed: bad %v ok %d %v", bad, ok, err)
	}
	if bad, ok, err := verify(cache, []claim{{files: []string{sum}, dirs: map[string]bool{m: true}}}); err != nil || len(bad) != 0 || ok != 1 {
		t.Fatalf("claimed and recorded: bad %v ok %d %v", bad, ok, err)
	}
}

// The fill's checkout keeps the commit's symbolic links, as the box's clone
// does: a go.sum linked to a checked-in sum file, and a go.work member that
// is a link to a module directory, reach go as they reach the box's go, and
// the fill verifies through them.
func TestModCacheReadsThroughTheCommitsLinks(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	app, appSha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	})
	sum := mcRun(t, app, nil, "git", "show", appSha+":go.sum") + "\n"
	for name, files := range map[string]map[string]string{
		"a linked go.sum": {
			"go.mod":       "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
			"app.go":       "package app\n\nimport _ \"example.com/dep\"\n",
			"sums/app.sum": sum,
			"go.sum":       "-> sums/app.sum",
		},
		"a workspace member that is a link": {
			"go.work":            "go 1.21\n\nuse ./lib\n",
			"modules/lib/go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
			"modules/lib/go.sum": sum,
			"modules/lib/a.go":   "package app\n\nimport _ \"example.com/dep\"\n",
			"lib":                "-> modules/lib",
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo, sha := commitApp(t, files)
			cache := filepath.Join(t.TempDir(), "modcache")
			t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
			m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
			got, failed, err := m.Fill(context.Background(), sha)
			if err != nil || got == "" {
				t.Fatalf("a fill through the commit's links: %q %v %v", got, failed, err)
			}
		})
	}
}

// Every entry of a cache handed to the box carries the parent's group (the
// agent's): an entry outside it is found.
func TestForeignGroupFindsAnEntryOutsideTheGroup(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	gid, err := groupOf(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := foreignGroup(dir, gid); err != nil || p != "" {
		t.Fatalf("one group: %q %v", p, err)
	}
	if p, err := foreignGroup(dir, gid+1); err != nil || p == "" {
		t.Fatalf("another group: %q %v", p, err)
	}
}

// A go.mod naming a newer go than the image's runs that release's go (which
// the image's go fetched into the fill's own toolchain cache, never into the
// launch's): every other go run uses it with GOTOOLCHAIN=local. A fake image
// go here reports a GOROOT under that cache when asked with GOTOOLCHAIN=auto.
func TestToolchainForUsesTheSwitchedRelease(t *testing.T) {
	home := t.TempDir()
	tc := filepath.Join(home, "toolchains", "golang.org", "toolchain@v0.0.1-go1.99.0.linux-amd64")
	fake := filepath.Join(t.TempDir(), "go")
	script := "#!/bin/sh\n[ \"$GOTOOLCHAIN\" = auto ] && [ \"$GOMODCACHE\" = \"" + filepath.Join(home, "toolchains") + "\" ] || exit 3\necho " + tc + "\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil { // #nosec G306 -- a test tool
		t.Fatal(err)
	}
	env := fillEnv(home, "/launch-cache", DefaultProxy, DefaultSumDB, "")
	got, err := Download{}.toolchainFor(context.Background(), fake, t.TempDir(), env)
	if err != nil || got != filepath.Join(tc, "bin", "go") {
		t.Fatalf("toolchainFor: %q %v", got, err)
	}
	if !slices.Contains(env, "GOTOOLCHAIN=local") || !slices.Contains(env, "GOMODCACHE=/launch-cache") {
		t.Fatalf("every other go run switches nothing and fills the launch's cache: %q", env)
	}
	// A GOROOT outside the fill's toolchain cache is the image's own go.
	img := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(img, []byte("#!/bin/sh\necho /usr/lib/golang\n"), 0o700); err != nil { // #nosec G306 -- a test tool
		t.Fatal(err)
	}
	if got, err := (Download{}).toolchainFor(context.Background(), img, t.TempDir(), env); err != nil || got != img {
		t.Fatalf("the image's go: %q %v", got, err)
	}
}

// A vendored module's go.sum governs no download, so it vouches for nothing
// in the cache: an app whose own go.sum does not record a dependency it
// fetched is not verified by a vendored module elsewhere in the commit that
// does.
func TestModCacheVerifiesOnlyAgainstModulesItFetchedFor(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	tidy, tidySha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	})
	sum := mcRun(t, tidy, nil, "git", "show", tidySha+":go.sum") + "\n"
	var modLine string
	for _, l := range strings.Split(sum, "\n") {
		if strings.Contains(l, "/go.mod ") {
			modLine = l + "\n"
		}
	}
	repo, sha := commitApp(t, map[string]string{
		"app/go.mod":                        "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app/go.sum":                        modLine, // the dependency's go.mod hash only: its source is not pinned
		"app/app.go":                        "package app\n\nimport _ \"example.com/dep\"\n",
		"lib/go.mod":                        "module example.com/lib\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"lib/go.sum":                        sum, // pins it, but lib vendors and fetches nothing
		"lib/lib.go":                        "package lib\n\nimport _ \"example.com/dep\"\n",
		"lib/vendor/modules.txt":            "# example.com/dep v1.0.0\n## explicit\nexample.com/dep\n",
		"lib/vendor/example.com/dep/dep.go": "package dep\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	got, failed, err := m.Fill(context.Background(), sha)
	if err != nil || got != "" {
		t.Fatalf("a vendored module's go.sum vouched for the app's download: %q %v %v", got, failed, err)
	}
}

// The fill's home (its toolchains and build cache) counts against the
// budget with the launch's cache.
func TestSizeOfCountsEveryPath(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(a, "x"), make([]byte, 100), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b, "y"), make([]byte, 50), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := sizeOf(a, b); err != nil || n != 150 {
		t.Fatalf("sizeOf %d %v, want 150", n, err)
	}
}

// Each fetch is verified against its own sum files: a module that both an
// app and a tool fetched passes only when each one's go.sum pins it, so a
// tool's go.sum (stale and dependency-free, or a real requirement) never
// vouches for the app's unpinned download.
func TestModCacheVerifiesEachFetchAgainstItsOwnSums(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	tidy, tidySha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	})
	sum := mcRun(t, tidy, nil, "git", "show", tidySha+":go.sum") + "\n"
	var modLine string
	for _, l := range strings.Split(sum, "\n") {
		if strings.Contains(l, "/go.mod ") {
			modLine = l + "\n"
		}
	}
	for name, toolMod := range map[string]string{
		"a dependency-free tool's stale go.sum": "module example.com/tool\n\ngo 1.21\n",
		"a tool that requires it too":           "module example.com/tool\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
	} {
		t.Run(name, func(t *testing.T) {
			repo, sha := commitApp(t, map[string]string{
				"app/go.mod":  "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
				"app/go.sum":  modLine, // its source is not pinned
				"app/app.go":  "package app\n\nimport _ \"example.com/dep\"\n",
				"tool/go.mod": toolMod,
				"tool/go.sum": sum, // pins it
				"tool/t.go":   "package tool\n",
			})
			cache := filepath.Join(t.TempDir(), "modcache")
			t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
			m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
			got, failed, err := m.Fill(context.Background(), sha)
			if err != nil || got != "" {
				t.Fatalf("the tool's go.sum vouched for the app's download: %q %v %v", got, failed, err)
			}
		})
	}
}

// In a workspace the go.work.sum and the go.sum of every module the go.work
// uses govern each member's fetch; a module the go.work does not use does
// not.
func TestGoverningSumsFollowTheWorkspace(t *testing.T) {
	tree := t.TempDir()
	for f, body := range map[string]string{
		"go.work":       "go 1.21\n\nuse (\n\t./a\n\t./b\n)\n",
		"a/go.mod":      "module example.com/a\n",
		"b/go.mod":      "module example.com/b\n",
		"other/go.mod":  "module example.com/other\n",
		"solo/x/go.mod": "module example.com/x\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(tree, f)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{filepath.Join(tree, "go.work.sum"), filepath.Join(tree, "a", "go.sum"), filepath.Join(tree, "b", "go.sum")}
	if got, err := governingSums(tree, filepath.Join(tree, "a")); err != nil || !slices.Equal(got, want) {
		t.Fatalf("a workspace member: %v, want %v", got, want)
	}
	if got, err := governingSums(tree, filepath.Join(tree, "other")); err != nil || slices.Contains(got, filepath.Join(tree, "other", "go.sum")) {
		t.Fatalf("a module the go.work does not use: %v", got)
	}
}

// writesThroughModes probes whether this process can create a file in a
// directory whose mode denies it (root, or CAP_DAC_OVERRIDE).
func writesThroughModes(t *testing.T) bool {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	return os.WriteFile(filepath.Join(dir, "probe"), nil, 0o600) == nil
}

// A version one module's go refused (its go.sum records another hash) is
// never handed over, even when another module of the commit fetched it
// cleanly: the rejecting module's build would read it.
func TestModCacheWithholdsAVersionAnyFetchRefused(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	tidy, tidySha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	})
	sum := mcRun(t, tidy, nil, "git", "show", tidySha+":go.sum") + "\n"
	repo, sha := commitApp(t, map[string]string{
		"a/go.mod": "module example.com/a\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"a/go.sum": badSum, // go refuses the dependency for a
		"a/a.go":   "package a\n\nimport _ \"example.com/dep\"\n",
		"b/go.mod": "module example.com/b\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"b/go.sum": sum, // and fetches it for b
		"b/b.go":   "package b\n\nimport _ \"example.com/dep\"\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	got, failed, err := m.Fill(context.Background(), sha)
	if err != nil || got != "" {
		t.Fatalf("a version one fetch refused was handed over: %q %v %v", got, failed, err)
	}
}

// A go.work the fill cannot read in full or parse leaves the members' sum
// files unknown: that is an error, and the cache is withheld, never verified
// against a partial list.
func TestGoverningSumsRefusesAnUnreadableWorkspace(t *testing.T) {
	for name, body := range map[string]string{
		"over the bound": "go 1.21\n\nuse ./a\n" + strings.Repeat("// pad\n", maxGoMod/7+1),
		"does not parse": "go 1.21\n\nuse (\n",
	} {
		t.Run(name, func(t *testing.T) {
			tree := t.TempDir()
			if err := os.MkdirAll(filepath.Join(tree, "a"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(tree, "go.work"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := governingSums(tree, filepath.Join(tree, "a")); err == nil {
				t.Fatalf("an unreadable go.work governed %v", got)
			}
		})
	}
}

// Only the end of go's output ends its module list: output that stops
// decoding part-way is an error, so no cache is verified on a partial list.
func TestGoJSONRefusesOutputThatDoesNotDecode(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho '{\"Dir\":\"/a\"}'\necho '{not json'\n"), 0o700); err != nil { // #nosec G306 -- a test tool
		t.Fatal(err)
	}
	var seen []string
	err := Download{}.goJSON(context.Background(), fake, t.TempDir(), nil, func(e goEntry) { seen = append(seen, e.Dir) }, "mod", "download", "-json")
	if err == nil {
		t.Fatalf("output that stopped decoding after %v was a success", seen)
	}
	ok := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(ok, []byte("#!/bin/sh\necho '{\"Dir\":\"/a\"}'\necho '{\"Dir\":\"/b\"}'\n"), 0o700); err != nil { // #nosec G306 -- a test tool
		t.Fatal(err)
	}
	seen = nil
	if err := (Download{}).goJSON(context.Background(), ok, t.TempDir(), nil, func(e goEntry) { seen = append(seen, e.Dir) }, "mod", "download", "-json"); err != nil || len(seen) != 2 {
		t.Fatalf("a whole list: %v %v", seen, err)
	}
}

// A go.sum the commit links outside its own tree (here a checksum file
// holding the right hashes, as one in the node's Go installation might) pins
// nothing the commit recorded: the cache is withheld.
func TestModCacheWithholdsASumFileOutsideTheCommit(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy := fileProxy(t)
	app, appSha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	})
	outside := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(outside, []byte(mcRun(t, app, nil, "git", "show", appSha+":go.sum")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, files := range map[string]map[string]string{
		"a module's go.sum": {
			"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
			"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
			"go.sum": "-> " + outside,
		},
		"a workspace member's directory": {
			"go.work": "go 1.21\n\nuse (\n\t.\n\t./lib\n)\n",
			"go.mod":  "module example.com/root\n\ngo 1.21\n",
			"root.go": "package root\n",
			"lib":     "-> " + filepath.Dir(outside),
		},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "a workspace member's directory" {
				for f, b := range map[string]string{
					"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
					"a.go":   "package app\n\nimport _ \"example.com/dep\"\n",
				} {
					if err := os.WriteFile(filepath.Join(filepath.Dir(outside), f), []byte(b), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			repo, sha := commitApp(t, files)
			cache := filepath.Join(t.TempDir(), "modcache")
			t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
			m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
			got, failed, err := m.Fill(context.Background(), sha)
			if err != nil || got != "" {
				t.Fatalf("a sum file outside the commit verified the cache: %q %v %v", got, failed, err)
			}
			if !strings.Contains(strings.Join(failed, " "), "outside the commit's tree") {
				t.Fatalf("the reason is not named: %q", failed)
			}
		})
	}
}

// go output that stops decoding part-way leaves what go fetched unknown:
// the fill hands over no cache, whatever the valid prefix claimed.
func TestModCacheWithholdsTheCacheOnIncompleteJSON(t *testing.T) {
	repo, sha := commitApp(t, map[string]string{"go.mod": "module example.com/app\n\ngo 1.21\n", "a.go": "package app\n"})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	// A go that answers env with the image's own GOROOT and nothing for GOWORK,
	// fetches one module into the cache, and then prints a broken list.
	fake := filepath.Join(t.TempDir(), "go")
	script := `#!/bin/sh
case "$1 $2" in
"env GOROOT") echo /usr/lib/golang ;;
"env GOWORK") echo ;;
"mod download")
  d="$GOMODCACHE/example.com/dep@v1.0.0"; mkdir -p "$d"; echo "module example.com/dep" > "$d/go.mod"
  echo "{\"Dir\":\"$d\"}"; echo "{broken" ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil { // #nosec G306 -- a test tool
		t.Fatal(err)
	}
	m, _ := fillFor(t, repo, cache, fake, "off", "off")
	got, failed, err := m.Fill(context.Background(), sha)
	if err != nil || got != "" {
		t.Fatalf("incomplete JSON verified a cache: %q %v %v", got, failed, err)
	}
	if !strings.Contains(strings.Join(failed, " "), "did not decode") {
		t.Fatalf("the reason is not named: %q", failed)
	}
}

// A go.work use the fill cannot account for, absolute or climbing out of
// the commit with .., is an error: go takes it into the workspace too, so
// its go.sum would govern a fetch the fill never checked against it.
func TestGoverningSumsRefusesAUseOutsideTheCommit(t *testing.T) {
	for name, use := range map[string]string{
		"absolute":       "/usr/lib/golang/src",
		"escaping by ..": "../elsewhere",
	} {
		t.Run(name, func(t *testing.T) {
			tree := filepath.Join(t.TempDir(), "tree")
			for f, b := range map[string]string{
				"go.work":  "go 1.21\n\nuse (\n\t./a\n\t" + use + "\n)\n",
				"a/go.mod": "module example.com/a\n",
			} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(tree, f)), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(tree, f), []byte(b), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := governingSums(tree, filepath.Join(tree, "a"))
			if err == nil || !strings.Contains(err.Error(), "outside the commit's tree") {
				t.Fatalf("a use outside the commit governed %v (%v)", got, err)
			}
		})
	}
}
