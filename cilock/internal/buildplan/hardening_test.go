// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package buildplan

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A tracked directory named like a command substitution is a path in the
// drafted command, never a command: running the draft's sh -c creates no
// marker (Codex, #18100).
func TestDraftedShellCommandsQuoteRepositoryPaths(t *testing.T) {
	root := t.TempDir()
	evil := "$(touch " + filepath.Join(root, "marker") + ")"
	tree := []TreeFile{{Path: evil + "/CMakeLists.txt"}}
	d := Detect(root, "mono", tree)
	ran := 0
	for _, tg := range d.Policy.Targets {
		if len(tg.Command) != 3 || tg.Command[0] != "sh" || !strings.Contains(tg.Command[2], "touch") {
			continue
		}
		// Replace every program with true so only the shell's own
		// expansion could create the marker.
		script := strings.NewReplacer("cmake", "true").Replace(tg.Command[2])
		if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("%q: %v %s", script, err, out)
		}
		ran++
	}
	if ran == 0 {
		t.Fatalf("no drafted sh -c command named the directory: %+v", d.Policy.Targets)
	}
	if _, err := os.Stat(filepath.Join(root, "marker")); err == nil {
		t.Fatal("a repository path was executed by the drafted command")
	}
	if got := shq("it's"); got != `'it'\''s'` {
		t.Fatalf("shq(it's) = %s", got)
	}
}

// Three directories that normalise to one name, and an existing suffixed
// name, never collide, and each command and product carries the name its
// target ended up with.
func TestDraftNamesNeverCollide(t *testing.T) {
	x := &detector{names: map[string]int{}}
	got := make([]string, 0, 4)
	for _, base := range []string{"a-b", "a-b-2", "a-b", "a-b"} {
		name := x.unique(base)
		x.add(Target{Name: name})
		got = append(got, name)
	}
	want := []string{"a-b", "a-b-2", "a-b-3", "a-b-4"}
	if !slices.Equal(got, want) {
		t.Fatalf("names %v, want %v", got, want)
	}
	root := t.TempDir()
	tree := []TreeFile{{Path: "a.b/Dockerfile"}, {Path: "a_b/Dockerfile"}, {Path: "A.B/Dockerfile"}}
	d := Detect(root, "mono", tree)
	seen := map[string]bool{}
	for _, tg := range d.Policy.Targets {
		if seen[tg.Name] {
			t.Fatalf("two targets named %s", tg.Name)
		}
		seen[tg.Name] = true
		if !strings.Contains(tg.Product, tg.Name) {
			t.Errorf("target %s writes %s, which another target's name built", tg.Name, tg.Product)
		}
	}
}

// Dirty reads raw paths: a rename names both, a name with a space or a
// quote is not git's quoted display text.
func TestParseNameStatusZ(t *testing.T) {
	out := []byte("R100\x00old \"name\".go\x00new name.go\x00M\x00plain.go\x00C075\x00a.go\x00b.go\x00A\x00tab\tname.go\x00")
	got := parseNameStatusZ(out)
	want := []string{`old "name".go`, "new name.go", "plain.go", "a.go", "b.go", "tab\tname.go"}
	if !slices.Equal(got, want) {
		t.Fatalf("paths %q, want %q", got, want)
	}
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "protocol.file.allow=always", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// With core.filemode=false git status ignores an executable-bit change, yet
// Tree hashes HEAD's mode: Dirty reads the modes whatever the setting (Codex,
// #18100).
func TestDirtySeesAModeChangeUnderFilemodeFalse(t *testing.T) {
	top := t.TempDir()
	gitIn(t, top, "init", "-q")
	gitIn(t, top, "config", "core.filemode", "false")
	script := filepath.Join(top, "run.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, top, "add", "run.sh")
	gitIn(t, top, "update-index", "--chmod=-x", "run.sh")
	gitIn(t, top, "commit", "-q", "-m", "one")
	if dirty, err := Dirty(top); err != nil || len(dirty) != 0 {
		t.Fatalf("a clean checkout: Dirty %v %v", dirty, err)
	}
	if err := os.Chmod(script, 0o700); err != nil { //nolint:gosec // the test sets the executable bit
		t.Fatal(err)
	}
	dirty, err := Dirty(top)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(dirty, "run.sh") {
		t.Fatalf("Dirty %v does not name a file whose executable bit changed", dirty)
	}
}

// A submodule's own .gitmodules can set ignore = all on a nested submodule:
// the top-level --ignore-submodules=none does not reach the status git runs
// inside the first one, so Dirty checks each initialized submodule itself and
// names the gitlink enclosing a nested change (Codex, #18100).
func TestDirtySeesANestedSubmoduleIgnoredByItsParent(t *testing.T) {
	leaf, mid, top := t.TempDir(), t.TempDir(), t.TempDir()
	gitIn(t, leaf, "init", "-q")
	gitIn(t, leaf, "commit", "-q", "--allow-empty", "-m", "one")
	gitIn(t, mid, "init", "-q")
	gitIn(t, mid, "submodule", "add", "-q", leaf, "leaf")
	gitIn(t, mid, "config", "-f", ".gitmodules", "submodule.leaf.ignore", "all")
	gitIn(t, mid, "add", ".gitmodules")
	gitIn(t, mid, "commit", "-q", "-m", "add leaf")
	gitIn(t, top, "init", "-q")
	gitIn(t, top, "submodule", "add", "-q", mid, "mid")
	gitIn(t, top, "submodule", "update", "--init", "--recursive", "-q")
	gitIn(t, top, "commit", "-q", "-m", "add mid")
	if dirty, err := Dirty(top); err != nil || len(dirty) != 0 {
		t.Fatalf("a clean checkout: Dirty %v %v", dirty, err)
	}
	gitIn(t, filepath.Join(top, "mid", "leaf"), "commit", "-q", "--allow-empty", "-m", "two")
	dirty, err := Dirty(top)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(dirty, "mid") {
		t.Fatalf("Dirty %v does not name the submodule enclosing a nested checkout at another commit", dirty)
	}
}

// No index flag or config setting hides an edited tracked file from Dirty,
// from any directory of the repository: each mechanism is applied to a file
// outside the subdirectory Dirty is asked from and to one inside it, and the
// answer is root-relative either way, as Tree's (Codex, #18100: six
// mechanisms were found one round at a time; the seventh was the subdirectory).
func TestNoGitSettingHidesAnEditedFileFromDirty(t *testing.T) {
	mechanisms := map[string]func(t *testing.T, top, file string){
		"assume-unchanged": func(t *testing.T, top, file string) { gitIn(t, top, "update-index", "--assume-unchanged", file) },
		"skip-worktree":    func(t *testing.T, top, file string) { gitIn(t, top, "update-index", "--skip-worktree", file) },
		"filemode=false":   func(t *testing.T, top, _ string) { gitIn(t, top, "config", "core.filemode", "false") },
		"plain":            func(t *testing.T, top, file string) {},
		"clean-filter": func(t *testing.T, top, file string) {
			gitIn(t, top, "config", "filter.hide.clean", "sed /edited/d")
			if err := os.WriteFile(filepath.Join(top, ".git", "info", "attributes"), []byte("*.go filter=hide\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, hide := range mechanisms {
		for _, from := range []string{".", "sub"} {
			top := t.TempDir()
			gitIn(t, top, "init", "-q")
			for _, f := range []string{"outside/a.go", "sub/b.go"} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(top, f)), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(top, f), []byte("package a\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			gitIn(t, top, "add", ".")
			gitIn(t, top, "commit", "-q", "-m", "one")
			for _, f := range []string{"outside/a.go", "sub/b.go"} {
				hide(t, top, f)
				if err := os.WriteFile(filepath.Join(top, f), []byte("package a\nvar edited = 1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			dirty, err := Dirty(filepath.Join(top, from))
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"outside/a.go", "sub/b.go"} {
				if !slices.Contains(dirty, f) {
					t.Errorf("%s, asked from %q: Dirty %v hides the edited %s", name, from, dirty, f)
				}
			}
		}
	}
}

// A populated submodule directory with no .git is not "not checked out": its
// sources cannot be verified against the gitlink, so the gitlink is dirty; an
// empty one (never initialised) is clean (Codex, #18100).
func TestDirtyTreatsAPopulatedSubmoduleWithoutGitMetadataAsDirty(t *testing.T) {
	sub, top := t.TempDir(), t.TempDir()
	gitIn(t, sub, "init", "-q")
	if err := os.WriteFile(filepath.Join(sub, "a.go"), []byte("package a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, sub, "add", ".")
	gitIn(t, sub, "commit", "-q", "-m", "one")
	gitIn(t, top, "init", "-q")
	gitIn(t, top, "submodule", "add", "-q", sub, "dep")
	gitIn(t, top, "commit", "-q", "-m", "add dep")
	if dirty, err := Dirty(top); err != nil || len(dirty) != 0 {
		t.Fatalf("a clean checkout: Dirty %v %v", dirty, err)
	}
	if err := os.Remove(filepath.Join(top, "dep", ".git")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(top, "dep", "a.go"), []byte("package a\nvar edited = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if dirty, err := Dirty(top); err != nil || !slices.Contains(dirty, "dep") {
		t.Fatalf("Dirty %v %v does not name a populated submodule with no .git", dirty, err)
	}
	if err := os.RemoveAll(filepath.Join(top, "dep")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(top, "dep"), 0o750); err != nil {
		t.Fatal(err)
	}
	if dirty, err := Dirty(top); err != nil || len(dirty) != 0 {
		t.Fatalf("an uninitialised submodule: Dirty %v %v", dirty, err)
	}
}
