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

func TestDetect(t *testing.T) {
	tree := []TreeFile{
		{Path: "go.mod"}, {Path: "web/package.json"}, {Path: "pnpm-lock.yaml"},
		{Path: "vendor/x/go.mod"}, {Path: "crates/a/Cargo.toml"}, {Path: "Dockerfile"},
	}
	d := Detect(t.TempDir(), "mono", tree)
	names := make([]string, 0, len(d.Policy.Targets))
	for _, tg := range d.Policy.Targets {
		names = append(names, tg.Name)
	}
	// web has no readable package.json in the temp dir, so it is asked about,
	// not made a target; vendor/ is a dependency.
	if got := strings.Join(names, ","); got != "crates-a,mono-image" {
		t.Fatalf("targets %s", got)
	}
	if len(d.Questions) == 0 {
		t.Fatal("no questions")
	}
}

// A submodule whose .gitmodules says ignore = all and that is checked out at
// another commit is still dirty: Tree records HEAD's gitlink, so a trace of
// the checked-out commit would be signed under the wrong digest (Codex,
// #18100).
func TestDirtySeesASubmoduleIgnoredByConfig(t *testing.T) {
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "protocol.file.allow=always", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	sub, top := t.TempDir(), t.TempDir()
	git(sub, "init", "-q")
	git(sub, "commit", "-q", "--allow-empty", "-m", "one")
	git(top, "init", "-q")
	git(top, "submodule", "add", "-q", sub, "dep")
	git(top, "config", "-f", ".gitmodules", "submodule.dep.ignore", "all")
	git(top, "add", ".gitmodules")
	git(top, "commit", "-q", "-m", "add dep")
	git(filepath.Join(top, "dep"), "commit", "-q", "--allow-empty", "-m", "two")
	dirty, err := Dirty(top)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(dirty, "dep") {
		t.Fatalf("Dirty %v does not name the submodule checked out at another commit", dirty)
	}
}

// git status never compares a file marked assume-unchanged or skip-worktree
// with its working copy, so an edit under either bit would sign the edited
// bytes under HEAD's digest. Dirty names those files (Codex, #18100).
func TestDirtySeesFilesStatusDoesNotCompare(t *testing.T) {
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	top := t.TempDir()
	git(top, "init", "-q")
	for _, f := range []string{"a.go", "b.go", "c.go"} {
		if err := os.WriteFile(filepath.Join(top, f), []byte("package a\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git(top, "add", ".")
	git(top, "commit", "-q", "-m", "one")
	git(top, "update-index", "--assume-unchanged", "a.go")
	git(top, "update-index", "--skip-worktree", "b.go")
	for _, f := range []string{"a.go", "b.go"} {
		if err := os.WriteFile(filepath.Join(top, f), []byte("package a\nvar edited = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dirty, err := Dirty(top)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(dirty, "a.go") || !slices.Contains(dirty, "b.go") || slices.Contains(dirty, "c.go") {
		t.Fatalf("Dirty %v, want a.go and b.go (edited under index bits status trusts) and not c.go", dirty)
	}
}

// An edit to a file a submodule's own index marks assume-unchanged is
// invisible to the superproject's status and ls-files; Dirty names the
// submodule's gitlink (Codex, #18100).
func TestDirtySeesUncomparedFilesInASubmodule(t *testing.T) {
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "protocol.file.allow=always", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	sub, top := t.TempDir(), t.TempDir()
	git(sub, "init", "-q")
	if err := os.WriteFile(filepath.Join(sub, "lib.go"), []byte("package lib\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(sub, "add", "lib.go")
	git(sub, "commit", "-q", "-m", "one")
	git(top, "init", "-q")
	git(top, "submodule", "add", "-q", sub, "dep")
	git(top, "commit", "-q", "-m", "add dep")
	if dirty, err := Dirty(top); err != nil || len(dirty) != 0 {
		t.Fatalf("a clean checkout: Dirty %v %v", dirty, err)
	}
	git(filepath.Join(top, "dep"), "update-index", "--assume-unchanged", "lib.go")
	if err := os.WriteFile(filepath.Join(top, "dep", "lib.go"), []byte("package lib\nvar edited = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirty, err := Dirty(top)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(dirty, "dep") {
		t.Fatalf("Dirty %v does not name the submodule holding an uncompared edit", dirty)
	}
}
