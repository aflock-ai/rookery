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

package boxstep

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const nonce = "0123456789abcdef0123456789abcdef"

func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-C", dir}, args...)...)
	c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t",
		"GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_GLOBAL="+os.DevNull)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// nodeRepo is the node's checkout: two commits, the older one the plan's.
func nodeRepo(t *testing.T) (dir, sha string) {
	t.Helper()
	dir = t.TempDir()
	gitT(t, dir, "init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitT(t, dir, "add", "a.txt")
	gitT(t, dir, "commit", "-q", "-m", "one")
	sha = gitT(t, dir, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitT(t, dir, "commit", "-q", "-am", "two")
	return dir, sha
}

func plan(repo, sha string) Plan {
	return Plan{Sha: sha, Step: "test", Argv: []string{"/nix/store/abc-go/bin/go", "test", "./..."},
		BinDir: "/nix/store/abc-toolchain/bin", Nonce: nonce, Repo: repo}
}

func writePlan(t *testing.T, dir string, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, PlanName)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadPlanTakesOnlyThePlanInTheLaunchDirectory(t *testing.T) {
	launch := t.TempDir()
	good := plan("/var/lib/pushgate/compute/repo", strings.Repeat("a", 40))
	if p, err := ReadPlan(writePlan(t, launch, good), launch); err != nil || !slices.Equal(p.Argv, good.Argv) {
		t.Fatalf("the control: %+v %v", p, err)
	}
	if _, err := ReadPlan(writePlan(t, t.TempDir(), good), launch); err == nil {
		t.Error("a plan outside the launch directory was read")
	}
	for name, mut := range map[string]func(map[string]any){
		"unknown field":           func(m map[string]any) { m["shell"] = "sh" },
		"short sha":               func(m map[string]any) { m["sha"] = "abc" },
		"illegal step":            func(m map[string]any) { m["step"] = "../x" },
		"no argv":                 func(m map[string]any) { m["argv"] = []string{} },
		"argv[0] outside store":   func(m map[string]any) { m["argv"] = []string{"/usr/bin/curl"} },
		"argv[0] leaves checkout": func(m map[string]any) { m["argv"] = []string{"../../bin/sh"} },
		"bin dir outside store":   func(m map[string]any) { m["bin_dir"] = "/usr/bin" },
		"short nonce":             func(m map[string]any) { m["nonce"] = "abc" },
		"relative repo":           func(m map[string]any) { m["repo"] = "repo" },
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := json.Marshal(good)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			mut(m)
			if _, err := ReadPlan(writePlan(t, launch, m), launch); err == nil {
				t.Fatal("read")
			}
		})
	}
}

type execed struct {
	dir        string
	argv0      string
	argv, envs []string
}

func box(t *testing.T, ws string, got *execed) Box {
	t.Helper()
	return Box{
		Workspace: ws, Cilock: "/usr/libexec/cilockd/cilock",
		Environ: []string{"CILOCK_NODE_SIGN_SOCKET=/run/cilock-launch/a/sign.sock", "CILOCK_LAUNCH_ID=l1",
			"CILOCK_COLLECTION_DIR=/w/.cilock/launches/l1", "CILOCK_EXPERIMENTAL_NODE=1", "AWS_SECRET_ACCESS_KEY=x", "PATH=/usr/bin"},
		Exec: func(dir, argv0 string, argv, env []string) error {
			*got = execed{dir, argv0, argv, env}
			return nil
		},
	}
}

// The box clones a fresh copy at the plan's sha, removing what the last run
// left, and execs cilock run there with exactly the step's environment.
func TestRunCopiesTheCommitAndExecsCilockRun(t *testing.T) {
	repo, sha := nodeRepo(t)
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "run", "stale"), 0o700); err != nil {
		t.Fatal(err)
	}
	var got execed
	p := plan(repo, sha)
	if err := box(t, ws, &got).Run(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(ws, "run")
	if got.dir != run {
		t.Fatalf("exec in %q, want %q", got.dir, run)
	}
	if _, err := os.Stat(filepath.Join(run, "stale")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the last run's directory survived")
	}
	if head := gitT(t, run, "rev-parse", "HEAD"); head != sha {
		t.Fatalf("run is at %s, want %s", head, sha)
	}
	if b, _ := os.ReadFile(filepath.Join(run, "a.txt")); string(b) != "one" {
		t.Fatalf("checkout holds %q", b)
	}
	want := append([]string{"/usr/libexec/cilockd/cilock", "run", "--step", "test", "--env-capture-allowlist", NonceEnv,
		"-a", "environment", "-a", "alps-evidence", "-a", "git", "--"}, p.Argv...)
	if got.argv0 != want[0] || !slices.Equal(got.argv, want) {
		t.Fatalf("exec %q %q, want %q", got.argv0, got.argv, want)
	}
	wantEnv := []string{"CILOCK_COLLECTION_DIR=/w/.cilock/launches/l1", "CILOCK_EXPERIMENTAL_NODE=1", "CILOCK_LAUNCH_ID=l1",
		"CILOCK_NODE_SIGN_SOCKET=/run/cilock-launch/a/sign.sock", "CI=true", NonceEnv + "=" + nonce,
		"GOCACHE=" + filepath.Join(ws, ".cache", "go-build"), "GOMODCACHE=" + filepath.Join(ws, ".cache", "go-mod"),
		"HOME=" + filepath.Join(ws, ".home"), "LANG=C.UTF-8", "PATH=/nix/store/abc-toolchain/bin"}
	env := slices.Clone(got.envs)
	slices.Sort(env)
	slices.Sort(wantEnv)
	if !slices.Equal(env, wantEnv) {
		t.Fatalf("environment\n%q\nwant\n%q", env, wantEnv)
	}
	for _, d := range []string{".cache/go-build", ".cache/go-mod", ".home"} {
		if fi, err := os.Stat(filepath.Join(ws, d)); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Errorf("cache %s: %v %v", d, fi, err)
		}
	}
}

func TestRunRefusesACommitTheNodeDoesNotHold(t *testing.T) {
	repo, _ := nodeRepo(t)
	var got execed
	err := box(t, t.TempDir(), &got).Run(context.Background(), plan(repo, strings.Repeat("e", 40)))
	if err == nil || got.argv0 != "" {
		t.Fatalf("ran a commit the node does not hold: %v %+v", err, got)
	}
}
