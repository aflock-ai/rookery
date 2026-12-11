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

//go:build linux && roottest

// jade:ring nightly

package nodesetup

// The root harness (pushgate-compute/c6h.md, "Root test harness"): the module
// cache on a real node, as root, with real accounts, real systemd units and
// the real fill sandbox. It changes the machine it runs on (accounts, units,
// /var/lib/pushgate, /usr/libexec/cilockd), so it runs only on a throwaway
// instance: as root, with CILOCK_ROOTTEST=1, and with CILOCK_ROOTTEST_CILOCK
// naming the cilock binary under test. It needs the network (the public
// module proxy), go, git and systemd.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/workspacenode"
)

const (
	rtAgent  = "c6hagent"
	rtSecret = "NODE-SECRET-MARKER-c6h"
	// rtSecretDir is cilockd state: the fill's sandbox must not reach it.
	rtSecretDir = "/var/lib/cilockd/node/secretmod"
)

func rt(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// rtAs runs argv as user in dir with env (and nothing else), returning its
// output and error.
func rtAs(user, dir string, env []string, argv ...string) (string, error) {
	args := []string{"-u", user, "--", "env", "-i"}
	if dir != "" {
		args = append(args, "--chdir="+dir) // env's options come before its assignments
	}
	args = append(append(args, env...), argv...)
	c := exec.Command("runuser", args...)
	out, err := c.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func rtWrite(t *testing.T, p, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func rtAccount(t *testing.T, name string, args ...string) {
	t.Helper()
	if exec.Command("id", "-u", name).Run() == nil {
		return
	}
	rt(t, "useradd", append(args, name)...)
}

// rtApp is a module that needs a real dependency graph from the public
// proxy (rsc.io/quote and what it needs), with the go.sum go mod tidy makes
// under the go its go line names (GOTOOLCHAIN=auto), as its author's would.
func rtApp(t *testing.T, goLine string, extra map[string]string) map[string]string {
	t.Helper()
	files := map[string]string{
		"go.mod":  "module example.com/app\n\ngo " + goLine + "\n\nrequire rsc.io/quote v1.5.2\n",
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\n\t\"rsc.io/quote\"\n)\n\nfunc main() { fmt.Println(quote.Hello()) }\n",
	}
	for k, v := range extra {
		files[k] = v
	}
	gen := t.TempDir()
	for f, body := range files {
		rtWrite(t, filepath.Join(gen, f), body, 0o644)
	}
	c := exec.Command("go", "mod", "tidy")
	c.Dir = gen
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "GOMODCACHE=" + t.TempDir(), "GOPROXY=https://proxy.golang.org",
		"GOFLAGS=-mod=mod", "GOWORK=off", "GOTOOLCHAIN=auto", "GOSUMDB=sum.golang.org", "GOTELEMETRY=off", "CGO_ENABLED=0"}
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", gen).Run() })
	for f := range files {
		b, err := os.ReadFile(filepath.Join(gen, f))
		if err != nil {
			t.Fatal(err)
		}
		files[f] = string(b)
	}
	b, err := os.ReadFile(filepath.Join(gen, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	files["go.sum"] = string(b)
	return files
}

// rtCommit replaces the node checkout's tree with files and commits it.
func rtCommit(t *testing.T, repo string, files map[string]string) string {
	t.Helper()
	entries, _ := os.ReadDir(repo)
	for _, e := range entries {
		if e.Name() != ".git" {
			_ = os.RemoveAll(filepath.Join(repo, e.Name()))
		}
	}
	for f, body := range files {
		rtWrite(t, filepath.Join(repo, f), body, 0o644)
	}
	g := []string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com"}
	rt(t, "git", append(g, "add", "-A", ".")...)
	rt(t, "git", append(g, "commit", "-q", "--allow-empty", "-m", "app")...)
	return rt(t, "git", "-C", repo, "rev-parse", "HEAD")
}

func TestRootModCacheOnARealNode(t *testing.T) {
	// The variable, set only on a throwaway node as root, is the gate; no
	// ring sets it. Without root the first useradd fails, loudly.
	if os.Getenv("CILOCK_ROOTTEST") != "1" {
		t.Skip("the root harness: as root on a throwaway node, with CILOCK_ROOTTEST=1")
	}
	cilock := os.Getenv("CILOCK_ROOTTEST_CILOCK")
	if cilock == "" {
		t.Fatal("CILOCK_ROOTTEST_CILOCK names the cilock under test")
	}
	h, err := nodeinstall.DefaultHost()
	if err != nil {
		t.Fatal(err)
	}

	// The node's accounts and directories, as setup makes them.
	rtAccount(t, nodeunit.NodeUser, "--system", "--user-group", "--no-create-home", "--home-dir", "/var/lib/cilockd", "--shell", "/usr/sbin/nologin")
	rtAccount(t, rtAgent, "--create-home", "--user-group")
	if err := computeDir(h, rtAgent); err != nil {
		t.Fatal("setup's compute directories:", err)
	}
	t.Log("tmpfiles:\n" + rt(t, "cat", h.Root+computeTmpfiles))
	t.Log(rt(t, "stat", "-c", "%n %U:%G %a", nodeunit.ComputeDir, nodeunit.FillDir, nodeunit.FillOutDir, nodeunit.ComputeModCacheDir))

	// The cilock under test where the fill unit runs it, the unit, and the
	// polkit rule that lets cilockd start it.
	rt(t, "install", "-D", "-m", "0755", "-o", "root", "-g", "root", cilock, nodeunit.ShimPath)
	rtWrite(t, nodeunit.FillUnitPath, nodeunit.FillUnit, 0o644)
	polkit := false
	if fi, err := os.Stat("/etc/polkit-1/rules.d"); err == nil && fi.IsDir() {
		rtWrite(t, nodeinstall.PolkitRulePath, nodeinstall.PolkitRule, 0o644)
		polkit = true
	}
	rt(t, "systemctl", "daemon-reload")

	// cilockd state the fill must never reach, readable by every account here
	// on purpose: only the fill unit's sandbox (InaccessiblePaths=) stands
	// between a commit's replace and it.
	rtWrite(t, filepath.Join(rtSecretDir, "go.mod"), "module example.com/secret\n\ngo 1.21\n", 0o644)
	rtWrite(t, filepath.Join(rtSecretDir, "s.go"), "package secret\n\nconst S = \""+rtSecret+"\"\n", 0o644)
	rt(t, "chmod", "-R", "a+rX", "/var/lib/cilockd")
	if out, err := rtAs("nobody", "", []string{"PATH=/usr/bin:/bin"}, "cat", filepath.Join(rtSecretDir, "s.go")); err != nil || !strings.Contains(out, rtSecret) {
		t.Fatalf("the secret must be readable outside the sandbox for this to test the sandbox: %q %v", out, err)
	}

	repo := nodeunit.ComputeRepoDir
	if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
		rt(t, "git", "init", "-q", "--shared=0644", repo)
	}
	start := func(ctx context.Context) error {
		var c *exec.Cmd
		if polkit {
			// As on a node: cilockd starts the unit through the polkit rule.
			c = exec.CommandContext(ctx, "runuser", "-u", nodeunit.NodeUser, "--", "systemctl", "--no-ask-password", "start", nodeunit.FillUnitName)
		} else {
			c = exec.CommandContext(ctx, "systemctl", "start", nodeunit.FillUnitName)
		}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Logf("start %s: %v\n%s\n%s", nodeunit.FillUnitName, err, out, journal(nodeunit.FillUnitName))
		}
		return err
	}
	t.Logf("polkit rule installed: %v (cilockd starts the unit through it when true; root otherwise)", polkit)
	m := &workspacenode.ModCache{Repo: repo, Tree: nodeunit.FillTreeDir, Request: nodeunit.FillRequest,
		Out: nodeunit.FillOutDir, Dir: nodeunit.ComputeModCacheDir, Run: start}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	app := rtApp(t, "1.21", nil)
	sha := rtCommit(t, repo, app)
	t0 := time.Now()
	cache, failed, err := m.Fill(ctx, sha)
	t.Logf("fill: %s, cache %q, notes %q, err %v", time.Since(t0), cache, failed, err)
	if err != nil || cache == "" {
		t.Fatalf("the fill handed over no cache: %v %q\n%s", err, failed, journal(nodeunit.FillUnitName))
	}
	t.Log(rt(t, "stat", "-c", "%n %U:%G %A", cache))
	t.Log(rt(t, "sh", "-c", "find "+cache+" -maxdepth 3 -printf '%u:%g %m %p\\n' | head -20"))

	// The agent: reads the cache through the setgid group and builds offline.
	home := "/home/" + rtAgent
	src := filepath.Join(home, "app")
	_ = os.RemoveAll(src)
	for f, body := range app {
		rtWrite(t, filepath.Join(src, f), body, 0o644)
	}
	rt(t, "chown", "-R", rtAgent+":"+rtAgent, src)
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + home, "GOMODCACHE=" + cache, "GOPROXY=off", "GOTOOLCHAIN=local",
		"GOWORK=off", "GOTELEMETRY=off", "CGO_ENABLED=0", "GOCACHE=" + filepath.Join(home, ".gocache")}
	out, err := rtAs(rtAgent, src, env, "go", "build", "-o", filepath.Join(src, "app"), ".")
	if err != nil {
		t.Fatalf("the agent could not build offline from the launch's cache: %v\n%s", err, out)
	}
	if out, err := rtAs(rtAgent, src, env, filepath.Join(src, "app")); err != nil || !strings.Contains(out, "Hello") {
		t.Fatalf("the built program: %q %v", out, err)
	}
	t.Log("the agent built and ran the app offline from the cache")
	if out, err := rtAs(rtAgent, "", env, "ls", nodeunit.ComputeModCacheDir); err == nil {
		t.Errorf("the agent listed the parent of every launch's cache: %q", out)
	}
	if out, err := rtAs(rtAgent, "", env, "touch", filepath.Join(cache, "planted")); err == nil {
		t.Errorf("the agent wrote into the cache: %q", out)
	}
	if out, err := rtAs("nobody", "", []string{"PATH=/usr/bin:/bin"}, "ls", cache); err == nil {
		t.Errorf("another account read the cache: %q", out)
	}

	// A go.mod naming a newer go than the image's: the fill's go switches to
	// that toolchain (GOTOOLCHAIN=auto), and the cache handed over holds the
	// modules, never the toolchain.
	newer := rtApp(t, "1.27.5", nil)
	cache3, failed3, err := m.Fill(ctx, rtCommit(t, repo, newer))
	t.Logf("a newer go: cache %q, notes %q, err %v", cache3, failed3, err)
	if err != nil || cache3 == "" {
		t.Errorf("a go.mod naming a newer go handed over no cache: %v %q", err, failed3)
	} else if tc, _ := filepath.Glob(filepath.Join(cache3, "golang.org", "toolchain@*")); len(tc) > 0 {
		t.Errorf("the cache holds the fill's toolchain: %v", tc)
	}

	// A burst of short launches: each starts the unit two or three times,
	// past systemd's default start-rate limit (5 in 10 s).
	for i := 0; i < 12; i++ {
		if err := m.Clean(ctx); err != nil {
			t.Fatalf("start %d of a burst: %v\n%s", i+1, err, journal(nodeunit.FillUnitName))
		}
	}

	// Clean: nothing is left.
	if err := m.Clean(ctx); err != nil {
		t.Fatal("clean:", err)
	}
	if left := rt(t, "ls", "-A", nodeunit.ComputeModCacheDir); left != "" {
		t.Fatalf("clean left %q", left)
	}

	// A commit whose replace points at cilockd's state: the fill's sandbox
	// cannot read it, and nothing of it reaches the cache, the result or the
	// journal.
	secret := rtApp(t, "1.21", nil)
	secret["go.mod"] = strings.Replace(secret["go.mod"], "require rsc.io/quote v1.5.2",
		"require (\n\trsc.io/quote v1.5.2\n\texample.com/secret v0.0.0\n)\n\nreplace example.com/secret => "+rtSecretDir, 1)
	secret["main.go"] = "package main\n\nimport (\n\t\"fmt\"\n\n\t\"example.com/secret\"\n\t\"rsc.io/quote\"\n)\n\nfunc main() { fmt.Println(quote.Hello(), secret.S) }\n"
	sha2 := rtCommit(t, repo, secret)
	cache2, failed2, err := m.Fill(ctx, sha2)
	t.Logf("the replace fill: cache %q, notes %q, err %v", cache2, failed2, err)
	if strings.Contains(strings.Join(failed2, " "), rtSecret) {
		t.Error("the fill's notes carry the secret")
	}
	if j := journal(nodeunit.FillUnitName); strings.Contains(j, rtSecret) {
		t.Error("the journal carries the secret")
	}
	if cache2 != "" {
		if out, _ := exec.Command("grep", "-rl", rtSecret, cache2).CombinedOutput(); len(out) > 0 {
			t.Errorf("the cache holds the secret: %s", out)
		}
	}
	// The sandbox denied the replace: go could not read the directory, so the
	// module was not filled (a fill that read it would fill the module and
	// note nothing).
	if len(failed2) == 0 || !strings.HasPrefix(failed2[0], ".: ") {
		t.Errorf("the fill read a replace into cilockd state (notes %q)", failed2)
	}
	if err := m.Clean(ctx); err != nil {
		t.Fatal("clean:", err)
	}
}

func journal(unit string) string {
	out, _ := exec.Command("journalctl", "-u", unit, "--no-pager", "-n", "200").CombinedOutput()
	return string(out)
}
