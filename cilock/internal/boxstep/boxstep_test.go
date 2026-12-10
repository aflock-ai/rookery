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
		"bare argv[0]":            func(m map[string]any) { m["argv"] = []string{"check"} },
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

// setUp makes what node setup makes: ComputeDir writable by its owner only,
// WorkDir in it. In a test both belong to the test's user, the TrustedUID box uses.
func setUp(t *testing.T, ws string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(ws, ComputeDir, WorkDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(ws, ComputeDir), 0o755); err != nil {
		t.Fatal(err)
	}
}

// box is rawBox in a workspace node setup has made, unless something is
// already at ComputeDir.
func box(t *testing.T, ws string, got *execed) Box {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(ws, ComputeDir)); errors.Is(err, os.ErrNotExist) {
		setUp(t, ws)
	}
	return rawBox(t, ws, got)
}

func rawBox(t *testing.T, ws string, got *execed) Box {
	t.Helper()
	return Box{
		Workspace: ws, Cilock: "/usr/libexec/cilockd/cilock", TrustedUID: os.Getuid(),
		Immutable: func(string) (bool, error) { return true, nil }, // setting it needs CAP_LINUX_IMMUTABLE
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
	setUp(t, ws)
	// What earlier runs left: their run directory, a sibling file, an old
	// launch's collections. Only the caches and this launch's directory stay.
	for _, d := range []string{"pushgate-compute/work/run/stale", "pushgate-compute/work/.cache/go-build/kept", "pushgate-compute/work/.cache/other/x", "pushgate-compute/work/.home/kept", "own/checkout"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A step can leave a directory it made read-only; the next run still clears it.
	if err := os.MkdirAll(filepath.Join(ws, "pushgate-compute", "work", "locked", "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pushgate-compute", "work", "locked", "inner", "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"pushgate-compute/work/locked/inner", "pushgate-compute/work/locked"} {
		if err := os.Chmod(filepath.Join(ws, d), 0o500); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"pushgate-compute/work/sibling.txt", "own.txt"} {
		if err := os.WriteFile(filepath.Join(ws, f), []byte("left"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A step can leave .cache itself read-only; the next run still clears inside it.
	if err := os.Chmod(filepath.Join(ws, "pushgate-compute", "work", ".cache"), 0o500); err != nil {
		t.Fatal(err)
	}
	var got execed
	p := plan(repo, sha)
	if err := box(t, ws, &got).Run(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(ws, "pushgate-compute", "work", "run")
	if got.dir != run {
		t.Fatalf("exec in %q, want %q", got.dir, run)
	}
	for _, gone := range []string{"pushgate-compute/work/.cache/other", "pushgate-compute/work/run/stale", "pushgate-compute/work/sibling.txt", "pushgate-compute/work/locked", "pushgate-compute/work/.home/kept"} {
		if _, err := os.Stat(filepath.Join(ws, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived into the next run", gone)
		}
	}
	for _, stays := range []string{"pushgate-compute/work/.cache/go-build/kept", "own/checkout", "own.txt"} {
		if _, err := os.Stat(filepath.Join(ws, stays)); err != nil {
			t.Errorf("%s was removed: %v", stays, err)
		}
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
		"GOCACHE=" + filepath.Join(ws, "pushgate-compute", "work", ".cache", "go-build"), "GOMODCACHE=" + filepath.Join(ws, "pushgate-compute", "work", ".cache", "go-mod"),
		"HOME=" + filepath.Join(ws, "pushgate-compute", "work", ".home"), "LANG=C.UTF-8", "PATH=/nix/store/abc-toolchain/bin"}
	env := slices.Clone(got.envs)
	slices.Sort(env)
	slices.Sort(wantEnv)
	if !slices.Equal(env, wantEnv) {
		t.Fatalf("environment\n%q\nwant\n%q", env, wantEnv)
	}
	for _, d := range []string{"pushgate-compute/work/.cache/go-build", "pushgate-compute/work/.cache/go-mod", "pushgate-compute/work/.home"} {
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

// Anything at ComputeDir that node setup did not make (an agent's own checkout
// of that name, whatever files it carries; a symlink; a file; one writable by
// others; one without WorkDir) is refused and left as it was.
func TestRunRefusesAComputeDirSetupDidNotMake(t *testing.T) {
	repo, sha := nodeRepo(t)
	for name, mk := range map[string]func(t *testing.T, root string){
		"nothing": func(*testing.T, string) {},
		"a symlink": func(t *testing.T, root string) {
			other := t.TempDir()
			if err := os.MkdirAll(filepath.Join(other, WorkDir, ".git"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, root); err != nil {
				t.Fatal(err)
			}
		},
		"a file": func(t *testing.T, root string) {
			if err := os.WriteFile(root, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"writable by others": func(t *testing.T, root string) {
			if err := os.MkdirAll(filepath.Join(root, WorkDir, ".git"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(root, 0o777); err != nil { // #nosec G302 -- the case under test
				t.Fatal(err)
			}
		},
		"no work directory": func(t *testing.T, root string) {
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"a symlinked work directory": func(t *testing.T, root string) {
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
			other := t.TempDir()
			if err := os.Mkdir(filepath.Join(other, ".git"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, filepath.Join(root, WorkDir)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ws := t.TempDir()
			root := filepath.Join(ws, ComputeDir)
			mk(t, root)
			var got execed
			if err := rawBox(t, ws, &got).Run(context.Background(), plan(repo, sha)); err == nil || got.argv0 != "" {
				t.Fatalf("ran over %s: %v", name, err)
			}
			if name == "writable by others" {
				if _, err := os.Stat(filepath.Join(root, WorkDir, ".git")); err != nil {
					t.Fatal("cleared a directory setup did not make")
				}
			}
			if name == "a symlinked work directory" {
				if _, err := os.Stat(filepath.Join(root, WorkDir, ".git")); err != nil {
					t.Fatal("cleared through a symlink")
				}
			}
		})
	}
	// An agent's checkout at that name, marks or not, is the agent's: the
	// box trusts only a ComputeDir another user (root, on a node) owns.
	ws := t.TempDir()
	root := filepath.Join(ws, ComputeDir)
	if err := os.MkdirAll(filepath.Join(root, WorkDir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, WorkDir, "untracked"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	var got execed
	b := box(t, ws, &got)
	b.TrustedUID = os.Getuid() + 1
	if err := b.Run(context.Background(), plan(repo, sha)); err == nil || got.argv0 != "" {
		t.Fatalf("ran over an agent's own checkout: %v", err)
	}
	for _, f := range []string{".git", "untracked"} {
		if _, err := os.Stat(filepath.Join(root, WorkDir, f)); err != nil {
			t.Fatalf("the agent's %s was cleared", f)
		}
	}
}

// A step that leaves .cache (or a kept cache) as a symlink to the agent's own
// checkout cannot make the next run clear or write into that checkout.
func TestRunNeverFollowsAKeptSymlink(t *testing.T) {
	repo, sha := nodeRepo(t)
	ws := t.TempDir()
	victim := filepath.Join(ws, "own")
	if err := os.MkdirAll(filepath.Join(victim, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	var got execed
	if err := box(t, ws, &got).Run(context.Background(), plan(repo, sha)); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(ws, ComputeDir, WorkDir)
	if err := os.RemoveAll(filepath.Join(work, ".cache")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(work, ".cache")); err != nil {
		t.Fatal(err)
	}
	if err := box(t, ws, &got).Run(context.Background(), plan(repo, sha)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(victim, ".git")); err != nil {
		t.Fatal("the run cleared the checkout a .cache symlink pointed at")
	}
	if fi, err := os.Lstat(filepath.Join(work, ".cache")); err != nil || !fi.IsDir() {
		t.Fatalf(".cache is %v %v, want a real directory", fi, err)
	}
	if _, err := os.Stat(filepath.Join(victim, "go-build")); err == nil {
		t.Fatal("the run made its cache inside the checkout")
	}
}

// A ComputeDir that is not immutable can be renamed out of the workspace by
// the agent, so box-step refuses it and clears nothing.
func TestRunRefusesAComputeDirThatIsNotImmutable(t *testing.T) {
	repo, sha := nodeRepo(t)
	ws := t.TempDir()
	setUp(t, ws)
	kept := filepath.Join(ws, ComputeDir, WorkDir, "kept")
	if err := os.WriteFile(kept, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var got execed
	b := box(t, ws, &got)
	b.Immutable = func(string) (bool, error) { return false, nil }
	if err := b.Run(context.Background(), plan(repo, sha)); err == nil || got.argv0 != "" {
		t.Fatalf("ran in a renamable compute directory: %v", err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatal("cleared a compute directory it refused")
	}
	b.Immutable = func(string) (bool, error) { return false, errors.New("no flags") }
	if err := b.Run(context.Background(), plan(repo, sha)); err == nil || got.argv0 != "" {
		t.Fatalf("an unreadable attribute read as immutable: %v", err)
	}
}
