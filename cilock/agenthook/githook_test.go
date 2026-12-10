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

package agenthook

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-C", dir}, args...)...)
	c.Env = append(withoutGitRepoSelection(os.Environ()), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_NOSYSTEM=1", "HOME="+t.TempDir())
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// newRepo is a fresh repository, and isolates every git this test runs
// (InstallCommitHook's included) from the developer's own configuration: a
// global core.hooksPath must not send a test's hook into the real one.
func newRepo(t *testing.T) string {
	t.Helper()
	global := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(global, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	// Overrides the caller set (a CI job's core.hooksPath) are cleared; the
	// test that exercises them sets its own.
	t.Setenv("GIT_CONFIG_COUNT", "0")
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	return dir
}

func TestTheCommitHookInstallsWhereGitRunsIt(t *testing.T) {
	plain := newRepo(t)
	custom := newRepo(t)
	git(t, custom, "config", "core.hooksPath", "githooks")
	linkedRepo := newRepo(t)
	git(t, linkedRepo, "commit", "-q", "--allow-empty", "-m", "base")
	linked := filepath.Join(t.TempDir(), "wt")
	git(t, linkedRepo, "worktree", "add", "-q", linked)
	for name, c := range map[string]struct{ from, want string }{
		"the repository's hooks":       {plain, filepath.Join(plain, ".git", "hooks")},
		"core.hooksPath":               {custom, filepath.Join(custom, "githooks")},
		"a linked worktree's (shared)": {linked, filepath.Join(linkedRepo, ".git", "hooks")},
	} {
		path, changed, err := InstallCommitHook(c.from)
		if err != nil || !changed {
			t.Fatalf("%s: %v %v", name, changed, err)
		}
		if same, _ := samePath(filepath.Dir(path), c.want); !same {
			t.Errorf("%s: installed in %s, git runs %s", name, filepath.Dir(path), c.want)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o111 == 0 {
			t.Errorf("%s: the hook is not executable: %v", name, err)
		}
		if _, changed, err := InstallCommitHook(c.from); err != nil || changed {
			t.Errorf("%s: a second install changed it: %v %v", name, changed, err)
		}
		if _, changed, err := UninstallCommitHook(c.from); err != nil || !changed {
			t.Errorf("%s: uninstall: %v %v", name, changed, err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: uninstall left the hook", name)
		}
		if _, changed, err := UninstallCommitHook(c.from); err != nil || changed {
			t.Errorf("%s: a second uninstall: %v %v", name, changed, err)
		}
	}
}

func TestAHookCilockDidNotWriteIsLeftAlone(t *testing.T) {
	repo := newRepo(t)
	path := filepath.Join(repo, ".git", "hooks", CommitHookName)
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho mine\n"), 0o755); err != nil { // #nosec G306 -- a test hook
		t.Fatal(err)
	}
	if _, _, err := InstallCommitHook(repo); !errors.Is(err, ErrNotOurHook) {
		t.Errorf("install over the user's hook: %v", err)
	}
	if _, _, err := UninstallCommitHook(repo); !errors.Is(err, ErrNotOurHook) {
		t.Errorf("uninstall of the user's hook: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "#!/bin/sh\necho mine\n" { // #nosec G304 -- test file
		t.Errorf("the user's hook changed: %q", b)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "elsewhere"), path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InstallCommitHook(repo); err == nil {
		t.Error("install followed a symlinked hook")
	}
}

// TestAnEditedHookIsTheUsers: a hook the user changed is theirs even when it
// keeps cilock's marker; install and uninstall leave it as it is.
func TestAnEditedHookIsTheUsers(t *testing.T) {
	repo := newRepo(t)
	path, _, err := InstallCommitHook(repo)
	if err != nil {
		t.Fatal(err)
	}
	edited := CommitHook + "./scripts/mine.sh \"$1\"\n"
	if err := os.WriteFile(path, []byte(edited), 0o755); err != nil { // #nosec G306 -- a test hook
		t.Fatal(err)
	}
	if _, _, err := InstallCommitHook(repo); !errors.Is(err, ErrNotOurHook) {
		t.Errorf("install over an edited hook: %v", err)
	}
	if _, _, err := UninstallCommitHook(repo); !errors.Is(err, ErrNotOurHook) {
		t.Errorf("uninstall of an edited hook: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != edited { // #nosec G304 -- test file
		t.Errorf("the edited hook changed: %q", b)
	}
}

// TestTheHookNeverStopsACommit: with cilock missing, or a cilock that fails,
// the commit goes through with its message untouched, and a cilock that is
// there was called as cilock session trailer <message file> message.
func TestTheHookNeverStopsACommit(t *testing.T) {
	record := filepath.Join(t.TempDir(), "argv")
	for name, cilock := range map[string]string{
		"no cilock":       "",
		"a failing one":   "#!/bin/sh\necho \"$@\" > '" + record + "'\necho broken >&2\nexit 3\n",
		"one that blocks": "#!/bin/sh\nexit 1\n",
	} {
		repo := newRepo(t)
		if _, _, err := InstallCommitHook(repo); err != nil {
			t.Fatal(err)
		}
		bin := t.TempDir()
		if cilock != "" {
			if err := os.WriteFile(filepath.Join(bin, "cilock"), []byte(cilock), 0o755); err != nil { // #nosec G306 -- a test fake
				t.Fatal(err)
			}
		}
		gitDir, _ := exec.LookPath("git")
		t.Setenv("PATH", bin+string(os.PathListSeparator)+filepath.Dir(gitDir)+string(os.PathListSeparator)+"/bin:/usr/bin")
		git(t, repo, "commit", "-q", "--allow-empty", "-m", "work")
		if msg := git(t, repo, "log", "-1", "--format=%B"); msg != "work" {
			t.Errorf("%s: the message changed: %q", name, msg)
		}
	}
	argv, err := os.ReadFile(record) // #nosec G304 -- test file
	if err != nil || string(argv) != "session trailer .git/COMMIT_EDITMSG message\n" {
		t.Errorf("the hook did not call cilock session trailer with the message file and its source: %q %v", argv, err)
	}
}

// TestTheHooksDirHonoursConfigOverrides: a core.hooksPath set through
// GIT_CONFIG_COUNT (a CI job's configuration) is where the hook goes.
func TestTheHooksDirHonoursConfigOverrides(t *testing.T) {
	repo := newRepo(t)
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
	t.Setenv("GIT_CONFIG_VALUE_0", "ci-hooks")
	path, _, err := InstallCommitHook(repo)
	if err != nil {
		t.Fatal(err)
	}
	if same, _ := samePath(filepath.Dir(path), filepath.Join(repo, "ci-hooks")); !same {
		t.Errorf("installed in %s, git runs ci-hooks", filepath.Dir(path))
	}
}

// TestAnInstalledHookThatLostItsExecBitIsRestored: git skips a hook it cannot
// execute, so install makes it executable again.
func TestAnInstalledHookThatLostItsExecBitIsRestored(t *testing.T) {
	repo := newRepo(t)
	path, _, err := InstallCommitHook(repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := InstallCommitHook(repo); err != nil || !changed {
		t.Fatalf("install over a non-executable hook: %v %v", changed, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("the hook is not 0755: %v", err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := InstallCommitHook(repo); err != nil || changed {
		t.Errorf("install over an executable 0700 hook: %v %v", changed, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("a 0700 hook's mode changed: %v", err)
	}
}

// TestAnEmptyHookIsSomeonesHook: an existing empty file is a hook someone
// wrote, not a missing one.
func TestAnEmptyHookIsSomeonesHook(t *testing.T) {
	repo := newRepo(t)
	path := filepath.Join(repo, ".git", "hooks", CommitHookName)
	if err := os.WriteFile(path, nil, 0o755); err != nil { // #nosec G306 -- a test hook
		t.Fatal(err)
	}
	if _, _, err := InstallCommitHook(repo); !errors.Is(err, ErrNotOurHook) {
		t.Errorf("install over an empty hook: %v", err)
	}
	if _, _, err := UninstallCommitHook(repo); !errors.Is(err, ErrNotOurHook) {
		t.Errorf("uninstall of an empty hook: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() != 0 {
		t.Errorf("the empty hook changed: %v", err)
	}
}
