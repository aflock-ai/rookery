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
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// repoWithSubmodule returns a clean top-level checkout holding one submodule
// "dep" with a source file, and the submodule's origin.
func repoWithSubmodule(t *testing.T) (top, origin string) {
	t.Helper()
	origin, top = t.TempDir(), t.TempDir()
	gitIn(t, origin, "init", "-q")
	if err := os.WriteFile(filepath.Join(origin, "a.go"), []byte("package a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, origin, "add", ".")
	gitIn(t, origin, "commit", "-q", "-m", "one")
	gitIn(t, top, "init", "-q")
	gitIn(t, top, "submodule", "add", "-q", origin, "dep")
	gitIn(t, top, "commit", "-q", "-m", "add dep")
	if dirty, err := Dirty(top); err != nil || len(dirty) != 0 {
		t.Fatalf("a clean checkout: Dirty %v %v", dirty, err)
	}
	return top, origin
}

// No way of damaging a gitlink's directory reports the gitlink clean: a
// directory replaced by a file, or one that cannot be read, is a difference
// (Codex, #18100). Only a verified missing or empty directory is not checked
// out.
func TestNoDamagedGitlinkDirectoryReportsClean(t *testing.T) {
	damage := map[string]func(t *testing.T, dep string){
		"replaced by a regular file": func(t *testing.T, dep string) {
			if err := os.RemoveAll(dep); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dep, []byte("not a directory\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"replaced by a symlink to a clean copy": func(t *testing.T, dep string) {
			clean := t.TempDir()
			if err := os.CopyFS(clean, os.DirFS(dep)); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(dep); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(clean, dep); err != nil {
				t.Fatal(err)
			}
		},
		"replaced by a symlink to nowhere": func(t *testing.T, dep string) {
			if err := os.RemoveAll(dep); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dep, "..", "nowhere"), dep); err != nil {
				t.Fatal(err)
			}
		},
		"unreadable without .git": func(t *testing.T, dep string) {
			if err := os.RemoveAll(filepath.Join(dep, ".git")); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dep, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dep, 0o700) }) //nolint:gosec // restores the test directory for removal
			if _, err := os.ReadDir(dep); err == nil {
				t.Skip("this process reads a mode-0 directory (privileged), so it cannot be made unreadable")
			}
		},
	}
	// Each damage is also tried with the gitlink's index entry flagged so
	// git status skips it: Dirty must see the damage on disk itself (Codex,
	// #19071: a dangling symlink passed once status was told to look away).
	hide := map[string][]string{
		"no index flag":    nil,
		"skip-worktree":    {"update-index", "--skip-worktree", "dep"},
		"assume-unchanged": {"update-index", "--assume-unchanged", "dep"},
	}
	for name, do := range damage {
		for flag, args := range hide {
			t.Run(name+", "+flag, func(t *testing.T) {
				top, _ := repoWithSubmodule(t)
				if args != nil {
					gitIn(t, top, args...)
				}
				do(t, filepath.Join(top, "dep"))
				// An error is a refusal to call it clean; only a clean answer is wrong.
				if dirty, err := Dirty(top); err == nil && !slices.Contains(dirty, "dep") {
					t.Fatalf("Dirty %v reports the damaged gitlink directory clean", dirty)
				}
			})
		}
	}
}

// A submodule whose core.worktree points at another clean checkout of the same
// commit is not verified by that checkout: the files under the gitlink path
// are what the build reads, so the resolved root must be that directory.
func TestASubmoduleWorktreeElsewhereIsNotTheCheckoutUnderTheGitlink(t *testing.T) {
	top, origin := repoWithSubmodule(t)
	clean := t.TempDir()
	gitIn(t, clean, "clone", "-q", origin, ".")
	dep := filepath.Join(top, "dep")
	gitIn(t, dep, "config", "core.worktree", clean)
	if err := os.WriteFile(filepath.Join(dep, "a.go"), []byte("package a\nvar edited = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if dirty, err := Dirty(top); err != nil || !slices.Contains(dirty, "dep") {
		t.Fatalf("Dirty %v %v: an edited submodule hides behind a core.worktree on a clean checkout", dirty, err)
	}
}

// Every file name git can store is hashed against its own blob: none is read
// back as something else by --stdin-paths (a leading '"' is unquoted as a C
// string), so an edit to any of them is dirty and an unedited one is clean.
func TestEveryTrackedNameHashesAsItself(t *testing.T) {
	names := []string{
		`"quoted.txt`, `"both"`, `a"b`, `back\slash`, `"\101"`, ` lead.txt`, `trail.txt `, `-dash.txt`,
		"tab\there.txt", "café.txt", "multi\nline.txt", "plain.txt", `{brace}.txt`, `#hash.txt`,
	}
	top := t.TempDir()
	gitIn(t, top, "init", "-q")
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(top, n), []byte("one\n"), 0o600); err != nil {
			t.Skipf("filesystem cannot hold %q: %v", n, err)
		}
	}
	gitIn(t, top, "add", "-A")
	gitIn(t, top, "commit", "-q", "-m", "one")
	if dirty, err := Dirty(top); err != nil || len(dirty) != 0 {
		t.Fatalf("a clean checkout: Dirty %v %v", dirty, err)
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(top, n), []byte("two\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dirty, err := Dirty(top)
		if err != nil || !slices.Contains(dirty, n) {
			t.Errorf("Dirty %q %v does not name the edited %q", dirty, err, n)
		}
		if err := os.WriteFile(filepath.Join(top, n), []byte("one\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// No redirection of what git reads makes Dirty verify bytes other than the
// checkout it was asked about: a replacement ref on HEAD's commit (top level
// or in a submodule), a top-level core.worktree on a clean checkout (asked
// from the root or a subdirectory), or GIT_DIR/GIT_WORK_TREE in the
// environment. Each case edits a tracked file; Dirty must name it or refuse
// (Codex, #19071: a submodule core.worktree, then replace refs and a
// top-level core.worktree, one round at a time).
func TestNoRedirectionMakesDirtyVerifyAnotherCheckout(t *testing.T) {
	edit := func(t *testing.T, file string) {
		t.Helper()
		if err := os.WriteFile(file, []byte("package a\nvar edited = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// replaceHead leaves repo's HEAD at its commit A, its index and files at
	// an edited commit B, and A replaced by B.
	replaceHead := func(t *testing.T, repo string) {
		t.Helper()
		a := revParse(t, repo, "HEAD")
		edit(t, filepath.Join(repo, "a.go"))
		gitIn(t, repo, "commit", "-q", "-am", "edited")
		b := revParse(t, repo, "HEAD")
		gitIn(t, repo, "replace", a, b)
		gitIn(t, repo, "update-ref", "--no-deref", "HEAD", a)
	}
	cases := map[string]func(t *testing.T) (ask string, want string){
		"replacement ref at the top level": func(t *testing.T) (string, string) {
			top := t.TempDir()
			gitIn(t, top, "init", "-q")
			if err := os.WriteFile(filepath.Join(top, "a.go"), []byte("package a\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			gitIn(t, top, "add", ".")
			gitIn(t, top, "commit", "-q", "-m", "one")
			replaceHead(t, top)
			return top, "a.go"
		},
		"replacement ref in a submodule": func(t *testing.T) (string, string) {
			top, _ := repoWithSubmodule(t)
			replaceHead(t, filepath.Join(top, "dep"))
			return top, "dep"
		},
		"core.worktree on a clean checkout, asked from the root": func(t *testing.T) (string, string) {
			_, origin := repoWithSubmodule(t)
			edited := t.TempDir()
			gitIn(t, edited, "clone", "-q", origin, ".")
			clean := t.TempDir()
			gitIn(t, clean, "clone", "-q", origin, ".")
			gitIn(t, edited, "config", "core.worktree", clean)
			edit(t, filepath.Join(edited, "a.go"))
			return edited, "a.go"
		},
		"core.worktree on a clean checkout, asked from a subdirectory": func(t *testing.T) (string, string) {
			origin := t.TempDir()
			gitIn(t, origin, "init", "-q")
			if err := os.MkdirAll(filepath.Join(origin, "sub"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(origin, "sub", "a.go"), []byte("package a\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			gitIn(t, origin, "add", ".")
			gitIn(t, origin, "commit", "-q", "-m", "one")
			edited, clean := t.TempDir(), t.TempDir()
			gitIn(t, edited, "clone", "-q", origin, ".")
			gitIn(t, clean, "clone", "-q", origin, ".")
			gitIn(t, edited, "config", "core.worktree", clean)
			edit(t, filepath.Join(edited, "sub", "a.go"))
			return filepath.Join(edited, "sub"), "sub/a.go"
		},
		"tracked directory replaced by a symlink to a clean copy": func(t *testing.T) (string, string) {
			return symlinkedDirRepo(t, "src")
		},
		"tracked parent two levels up replaced by a symlink": func(t *testing.T) (string, string) {
			return symlinkedDirRepo(t, "src/pkg")
		},
		"core.worktree on an enclosing clean repository": func(t *testing.T) (string, string) {
			outer := t.TempDir()
			gitIn(t, outer, "init", "-q")
			if err := os.WriteFile(filepath.Join(outer, "a.go"), []byte("package a\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			gitIn(t, outer, "add", ".")
			gitIn(t, outer, "commit", "-q", "-m", "one")
			edited := filepath.Join(outer, "edited")
			gitIn(t, outer, "clone", "-q", outer, edited)
			gitIn(t, edited, "config", "core.worktree", outer)
			edit(t, filepath.Join(edited, "a.go"))
			return edited, "a.go"
		},
		"GIT_DIR and GIT_WORK_TREE in the environment": func(t *testing.T) (string, string) {
			_, origin := repoWithSubmodule(t)
			edited, clean := t.TempDir(), t.TempDir()
			gitIn(t, edited, "clone", "-q", origin, ".")
			gitIn(t, clean, "clone", "-q", origin, ".")
			edit(t, filepath.Join(edited, "a.go"))
			t.Setenv("GIT_DIR", filepath.Join(clean, ".git"))
			t.Setenv("GIT_WORK_TREE", clean)
			return edited, "a.go"
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			ask, want := setup(t)
			// An error is a refusal to call it clean; only a clean answer is wrong.
			if dirty, err := Dirty(ask); err == nil && !slices.Contains(dirty, want) {
				t.Fatalf("Dirty(%s) %v: the edited %s is verified against another checkout", ask, dirty, want)
			}
		})
	}
}

func revParse(t *testing.T, dir, rev string) string {
	t.Helper()
	out, err := git(dir, "rev-parse", rev).Output()
	if err != nil {
		t.Fatalf("rev-parse %s: %v", rev, err)
	}
	return strings.TrimSpace(string(out))
}

// Every git command the package runs goes through git(), so its guards
// (no replacement objects, no inherited GIT_* environment) cover all of
// them: no other exec.Command appears in the package's non-test sources.
func TestEveryGitCommandGoesThroughTheHardenedRunner(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // this package's own source
		if err != nil {
			t.Fatal(err)
		}
		calls += strings.Count(string(b), "exec.Command(")
	}
	if calls != 1 {
		t.Fatalf("%d exec.Command calls in the package, want exactly the one inside git()", calls)
	}
}

// No program the repository configures runs while Dirty verifies it: clean,
// smudge and process filters, a textconv or external diff driver, an
// fsmonitor and every hook each touch a marker if git runs them, and Dirty
// is called over a checkout with an edited file, an assume-unchanged edit and
// a staged rename, the states that make git consult them. A program that runs
// can rewrite a file Dirty already verified (Codex, #18100 clean filters,
// #19071 status running a filter after the raw-byte check).
func TestDirtyRunsNoRepositoryConfiguredProgram(t *testing.T) {
	top := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	gitIn(t, top, "init", "-q")
	for _, f := range []string{"a.go", "b.go", "c.go"} {
		if err := os.WriteFile(filepath.Join(top, f), []byte("package a\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, top, "add", ".")
	gitIn(t, top, "commit", "-q", "-m", "one")
	gitIn(t, top, "mv", "c.go", "d.go")
	gitIn(t, top, "update-index", "--assume-unchanged", "b.go")
	if err := os.WriteFile(filepath.Join(top, "a.go"), []byte("package a\nvar edited = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(top, "b.go"), []byte("package a\nvar edited = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := "echo >> '" + marker + "'"
	hooks := filepath.Join(top, ".git", "hooks-all")
	if err := os.MkdirAll(hooks, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"post-index-change", "pre-commit", "post-checkout", "reference-transaction", "fsmonitor-watchman"} {
		if err := os.WriteFile(filepath.Join(hooks, h), []byte("#!/bin/sh\n"+run+"\n"), 0o700); err != nil { //nolint:gosec // an executable hook the test plants
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{
		"filter.x.clean":      run + "; cat",
		"filter.x.smudge":     run + "; cat",
		"filter.p.process":    run,
		"diff.x.textconv":     run + "; cat",
		"diff.external":       run,
		"core.fsmonitor":      run,
		"core.hooksPath":      hooks,
		"core.untrackedCache": "true",
	} {
		gitIn(t, top, "config", k, v)
	}
	if err := os.WriteFile(filepath.Join(top, ".git", "info", "attributes"), []byte("*.go filter=x diff=x\n*.txt filter=p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirty, err := Dirty(top)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("Dirty ran a program the repository configures")
	}
	for _, want := range []string{"a.go", "b.go", "d.go"} {
		if !slices.Contains(dirty, want) {
			t.Errorf("Dirty %v does not name %s", dirty, want)
		}
	}
}

// The same sweep in a partial clone: a staged delete whose blob was never
// fetched next to a staged add is what rename detection reads, and a lazy
// fetch runs the remote's configured upload-pack. Dirty fetches nothing
// (Codex, #19071).
func TestDirtyRunsNoRepositoryConfiguredProgramInAPartialClone(t *testing.T) {
	origin, top := t.TempDir(), t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	gitIn(t, origin, "init", "-q")
	gitIn(t, origin, "config", "uploadpack.allowFilter", "true")
	for _, f := range []string{"a.go", "c.go"} {
		if err := os.WriteFile(filepath.Join(origin, f), []byte("package a\n// "+f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, origin, "add", ".")
	gitIn(t, origin, "commit", "-q", "-m", "one")
	gitIn(t, top, "clone", "-q", "--filter=blob:none", "--no-checkout", "file://"+origin, ".")
	gitIn(t, top, "read-tree", "HEAD")
	gitIn(t, top, "rm", "-q", "--cached", "c.go")
	if err := os.WriteFile(filepath.Join(top, "d.go"), []byte("package a\n// c.go\nvar inexact = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, top, "add", "d.go")
	gitIn(t, top, "config", "remote.origin.uploadpack", "echo >> '"+marker+"'; git-upload-pack")
	dirty, err := Dirty(top)
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatalf("Dirty fetched through the remote's upload-pack (dirty %v, err %v)", dirty, err)
	}
	if err == nil && !slices.Contains(dirty, "d.go") {
		t.Errorf("Dirty %v does not name the staged d.go", dirty)
	}
}

// Every path Dirty reads back from git keeps its leading and trailing
// whitespace: a repository root or a submodule whose name begins or ends
// with a space or a tab is the directory it names, so a clean checkout is
// clean and an edit inside it is dirty (Codex, #19071: TrimSpace on
// rev-parse --show-toplevel read a clean "dep " as dirty).
func TestEveryGitPathReadKeepsItsWhitespace(t *testing.T) {
	origin := t.TempDir()
	gitIn(t, origin, "init", "-q")
	if err := os.WriteFile(filepath.Join(origin, "a.go"), []byte("package a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, origin, "add", ".")
	gitIn(t, origin, "commit", "-q", "-m", "one")
	for _, rootName := range []string{"repo", "repo ", " repo", "repo\t"} {
		for _, sub := range []string{"dep", "dep ", " dep", "dep\t", "  dep  "} {
			t.Run(rootName+"|"+sub, func(t *testing.T) {
				top := filepath.Join(t.TempDir(), rootName)
				if err := os.Mkdir(top, 0o750); err != nil {
					t.Fatal(err)
				}
				gitIn(t, top, "init", "-q")
				gitIn(t, top, "submodule", "add", "-q", origin, sub)
				gitIn(t, top, "commit", "-q", "-m", "add")
				if dirty, err := Dirty(top); err != nil || len(dirty) != 0 {
					t.Fatalf("a clean checkout: Dirty %q %v", dirty, err)
				}
				if err := os.WriteFile(filepath.Join(top, sub, "a.go"), []byte("package a\nvar edited = 1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if dirty, err := Dirty(top); err == nil && !slices.Contains(dirty, sub) {
					t.Fatalf("Dirty %q does not name the edited submodule %q", dirty, sub)
				}
			})
		}
	}
}

// No rewrite of a loose object hides an edit: the edited file is staged,
// and the loose object file of HEAD's commit, its root tree or the nested
// tree holding the file is overwritten with the bytes of the object that
// names the edited content, so the old id now reads as the edited tree.
// Dirty must name the file or refuse (Codex, #19071: git does not verify an
// object's content on read).
func TestNoObjectStoreTamperingHidesAnEdit(t *testing.T) {
	looseFile := func(top, id string) string { return filepath.Join(top, ".git", "objects", id[:2], id[2:]) }
	overwrite := func(t *testing.T, top, victim, with string) {
		t.Helper()
		b, err := os.ReadFile(looseFile(top, with)) //nolint:gosec // a loose object of the test repository
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(looseFile(top, victim)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(looseFile(top, victim), b, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]func(t *testing.T, top string){
		"nested tree": func(t *testing.T, top string) {
			overwrite(t, top, revParse(t, top, "HEAD:src"), writtenTree(t, top, "src"))
		},
		"root tree": func(t *testing.T, top string) {
			overwrite(t, top, revParse(t, top, "HEAD^{tree}"), writtenTree(t, top, ""))
		},
		"commit": func(t *testing.T, top string) {
			out, err := git(top, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", writtenTree(t, top, ""), "-m", "forged").Output()
			if err != nil {
				t.Fatal(err)
			}
			overwrite(t, top, revParse(t, top, "HEAD"), strings.TrimSpace(string(out)))
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			top := t.TempDir()
			gitIn(t, top, "init", "-q")
			if err := os.MkdirAll(filepath.Join(top, "src"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(top, "src", "a.go"), []byte("package a\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			gitIn(t, top, "add", ".")
			gitIn(t, top, "commit", "-q", "-m", "one")
			if err := os.WriteFile(filepath.Join(top, "src", "a.go"), []byte("package a\nvar edited = 1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			gitIn(t, top, "add", ".")
			tamper(t, top)
			// An error is a refusal to call it clean; only a clean answer is wrong.
			if dirty, err := Dirty(top); err == nil && !slices.Contains(dirty, "src/a.go") {
				t.Fatalf("Dirty %v reports the edit clean after the %s object was rewritten", dirty, name)
			}
		})
	}
}

// writtenTree writes the index as tree objects and returns the id of the
// tree at prefix ("" for the root).
func writtenTree(t *testing.T, top, prefix string) string {
	t.Helper()
	args := []string{"write-tree"}
	if prefix != "" {
		args = append(args, "--prefix="+prefix+"/")
	}
	out, err := git(top, args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// Every way the object reader can reject what git hands it returns an
// error promptly: a tree entry naming a blob far larger than a pipe buffer,
// a small blob, or an object that does not exist. None hangs Dirty (Codex,
// #19071: an early return left cat-file blocked writing the unread blob).
func TestEveryObjectReaderRejectionReturnsWithoutHanging(t *testing.T) {
	cases := map[string]func(t *testing.T, top string) string{
		"subtree naming a large blob": func(t *testing.T, top string) string {
			return hashObjectIn(t, top, "blob", bytes.Repeat([]byte("x"), 4<<20))
		},
		"subtree naming a small blob": func(t *testing.T, top string) string {
			return hashObjectIn(t, top, "blob", []byte("small\n"))
		},
		"subtree naming a missing object": func(_ *testing.T, _ string) string {
			return strings.Repeat("ab", 20)
		},
	}
	for name, child := range cases {
		t.Run(name, func(t *testing.T) {
			top := t.TempDir()
			gitIn(t, top, "init", "-q")
			gitIn(t, top, "commit", "-q", "--allow-empty", "-m", "one")
			raw, err := hex.DecodeString(child(t, top))
			if err != nil {
				t.Fatal(err)
			}
			tree := hashObjectIn(t, top, "tree", append([]byte("40000 sub\x00"), raw...))
			out, err := git(top, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", tree, "-m", "bad").Output()
			if err != nil {
				t.Fatal(err)
			}
			gitIn(t, top, "update-ref", "HEAD", strings.TrimSpace(string(out)))
			done := make(chan error, 1)
			go func() { _, err := Dirty(top); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("Dirty accepted a tree whose subtree is not a tree")
				}
			case <-time.After(30 * time.Second):
				t.Fatal("Dirty hung on an object the reader rejected")
			}
		})
	}
}

// A header may advertise any size: MaxInt would wrap size+1 and panic in make,
// and a merely huge one would allocate it before a byte is read. Both must be
// refused as errors, at and past the cap, without allocating.
func TestParseObjectSizeRejectsForgedSizes(t *testing.T) {
	for _, field := range []string{
		strconv.Itoa(math.MaxInt),
		strconv.Itoa(math.MaxInt - 1),
		strconv.Itoa(maxObjectSize + 1),
		"-1", "", "9223372036854775808", "1e9", "0x10",
	} {
		if n, err := parseObjectSize(field); err == nil {
			t.Errorf("size %q accepted as %d", field, n)
		}
	}
	for _, field := range []string{"0", "1", strconv.Itoa(maxObjectSize)} {
		if _, err := parseObjectSize(field); err != nil {
			t.Errorf("size %q refused: %v", field, err)
		}
	}
}

// A real tree larger than the cap is refused by Dirty itself, as an error.
func TestDirtyRefusesATreeLargerThanTheObjectCap(t *testing.T) {
	old := maxObjectSize
	maxObjectSize = 200 // above a commit (~150 bytes), below the 8-entry root tree (~320)
	t.Cleanup(func() { maxObjectSize = old })
	top := t.TempDir()
	gitIn(t, top, "init", "-q")
	for i := 0; i < 8; i++ {
		if err := os.WriteFile(filepath.Join(top, fmt.Sprintf("file-%d.txt", i)), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, top, "add", ".")
	gitIn(t, top, "commit", "-q", "-m", "one")
	if _, err := Dirty(top); err == nil {
		t.Fatal("Dirty read a tree larger than the object cap")
	}
}

// hashObjectIn writes body as a loose object of type typ, unchecked, and
// returns its id.
func hashObjectIn(t *testing.T, top, typ string, body []byte) string {
	t.Helper()
	cmd := git(top, "hash-object", "-t", typ, "-w", "--literally", "--stdin")
	cmd.Stdin = bytes.NewReader(body)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("hash-object -t %s: %v", typ, err)
	}
	return strings.TrimSpace(string(out))
}

// symlinkedDirRepo commits src/pkg/a.go, copies the clean directory dir out
// of the checkout, edits the file in place, then replaces dir with a symlink
// to the clean copy: the edited bytes are no longer reachable through the
// tracked path, and the clean copy is outside the checkout.
func symlinkedDirRepo(t *testing.T, dir string) (string, string) {
	t.Helper()
	top := t.TempDir()
	gitIn(t, top, "init", "-q")
	if err := os.MkdirAll(filepath.Join(top, "src", "pkg"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(top, "src", "pkg", "a.go"), []byte("package a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, top, "add", ".")
	gitIn(t, top, "commit", "-q", "-m", "one")
	clean := filepath.Join(t.TempDir(), "clean")
	if err := os.CopyFS(clean, os.DirFS(filepath.Join(top, dir))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(top, "src", "pkg", "a.go"), []byte("package a\nvar edited = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(top, dir), filepath.Join(t.TempDir(), "edited")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(clean, filepath.Join(top, dir)); err != nil {
		t.Fatal(err)
	}
	return top, "src/pkg/a.go"
}

// Every tree entry name git would refuse to check out is rejected, promptly:
// absolute, parent and self names, a name holding a slash, empty, and any
// spelling of .git. A tree carrying one is hashed correctly, so only the
// name check stands between it and a walk outside the checkout or forever
// (Codex, #19071).
func TestEveryInvalidTreeEntryNameIsRejected(t *testing.T) {
	for _, name := range []string{"/x", "..", ".", "a/b", "", ".git", ".GIT", "../x"} {
		t.Run(fmt.Sprintf("%q", name), func(t *testing.T) {
			top := t.TempDir()
			gitIn(t, top, "init", "-q")
			gitIn(t, top, "commit", "-q", "--allow-empty", "-m", "one")
			raw, err := hex.DecodeString(hashObjectIn(t, top, "blob", []byte("package a\n")))
			if err != nil {
				t.Fatal(err)
			}
			tree := hashObjectIn(t, top, "tree", append([]byte("100644 "+name+"\x00"), raw...))
			out, err := git(top, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", tree, "-m", "bad").Output()
			if err != nil {
				t.Fatal(err)
			}
			gitIn(t, top, "update-ref", "HEAD", strings.TrimSpace(string(out)))
			done := make(chan error, 1)
			go func() { _, err := Dirty(top); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatalf("Dirty accepted a tree entry named %q", name)
				}
			case <-time.After(30 * time.Second):
				t.Fatalf("Dirty hung on a tree entry named %q", name)
			}
		})
	}
}

// Git writes only 100644, 100755, 120000, 40000 and 160000. A hashed tree can
// carry any other mode, and entryDirty reads an unknown one as a regular
// file: a "120777" symlink replaced on disk by a regular file holding the
// target text would be clean. Such a tree is rejected, never compared
// (Codex, #19071).
func TestNoncanonicalTreeModeIsRejected(t *testing.T) {
	for _, mode := range []string{"120777", "100664", "100600", "040000", "0100644", "100", "644", "160001", "120001"} {
		t.Run(mode, func(t *testing.T) {
			top := t.TempDir()
			gitIn(t, top, "init", "-q")
			gitIn(t, top, "commit", "-q", "--allow-empty", "-m", "one")
			raw, err := hex.DecodeString(hashObjectIn(t, top, "blob", []byte("target")))
			if err != nil {
				t.Fatal(err)
			}
			tree := hashObjectIn(t, top, "tree", append([]byte(mode+" link\x00"), raw...))
			out, err := git(top, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", tree, "-m", "bad").Output()
			if err != nil {
				t.Fatal(err)
			}
			gitIn(t, top, "update-ref", "HEAD", strings.TrimSpace(string(out)))
			// The symlink's replacement: a regular file holding the target text.
			if err := os.WriteFile(filepath.Join(top, "link"), []byte("target"), 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := Dirty(top)
			if err == nil {
				t.Fatalf("Dirty accepted a tree entry with mode %s and reported %v", mode, got)
			}
		})
	}
}

// A tree whose every level names the next level twice expands 31 objects into
// 2^31 paths. Each object hashes and sizes correctly, so only an expansion
// budget stops it. It must error, quickly, under the default budget
// (Codex, #19071).
func TestSharedSubtreesDoNotExpandWithoutBound(t *testing.T) {
	top := t.TempDir()
	gitIn(t, top, "init", "-q")
	gitIn(t, top, "commit", "-q", "--allow-empty", "-m", "one")
	child := hashObjectIn(t, top, "blob", []byte("x"))
	for level := 0; level < 31; level++ {
		a, err := hex.DecodeString(child)
		if err != nil {
			t.Fatal(err)
		}
		body := append([]byte("40000 a\x00"), a...)
		body = append(append(body, []byte("40000 b\x00")...), a...)
		if level == 0 {
			body = append([]byte("100644 a\x00"), a...)
			body = append(append(body, []byte("100644 b\x00")...), a...)
		}
		child = hashObjectIn(t, top, "tree", body)
	}
	out, err := git(top, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", child, "-m", "bomb").Output()
	if err != nil {
		t.Fatal(err)
	}
	gitIn(t, top, "update-ref", "HEAD", strings.TrimSpace(string(out)))
	done := make(chan error, 1)
	go func() { _, err := Tree(top); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Tree expanded a 2^31-entry tree without error")
		}
	case <-time.After(60 * time.Second):
		t.Fatal("Tree did not stop on a shared-subtree bomb")
	}
}

// A chain of single-entry trees with long names stays under the entry budget
// but would build ~20 GB of joined paths at 20000 levels; 100 levels already
// pass the per-path bound, which is what the test needs. It must error promptly
// (Codex, #19071).
func TestDeepTreeChainIsRefusedBeforePathsAccumulate(t *testing.T) {
	top := t.TempDir()
	gitIn(t, top, "init", "-q")
	gitIn(t, top, "commit", "-q", "--allow-empty", "-m", "one")
	name := strings.Repeat("n", 100)
	child := hashObjectIn(t, top, "blob", []byte("x"))
	mode := "100644"
	for level := 0; level < 100; level++ { // jade:spawn-loop each level is a tree object that must be written; 100 levels of 100-byte names pass 4096 bytes
		raw, err := hex.DecodeString(child)
		if err != nil {
			t.Fatal(err)
		}
		child = hashObjectIn(t, top, "tree", append([]byte(mode+" "+name+"\x00"), raw...))
		mode = "40000"
	}
	out, err := git(top, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", child, "-m", "deep").Output()
	if err != nil {
		t.Fatal(err)
	}
	gitIn(t, top, "update-ref", "HEAD", strings.TrimSpace(string(out)))
	done := make(chan error, 1)
	go func() { _, err := Tree(top); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Tree accepted a 100-level chain of 100-byte names (10 KB path)")
		}
	case <-time.After(60 * time.Second):
		t.Fatal("Tree did not stop on a deep chain")
	}
}

// Cached tree bodies have a cumulative budget: a chain of large trees is
// retained whole while only a few entries are visited (Codex, #19071).
func TestChainOfLargeTreeBodiesIsRefusedAtTheCacheBudget(t *testing.T) {
	old := maxTreeCacheBytes
	maxTreeCacheBytes = 1500
	t.Cleanup(func() { maxTreeCacheBytes = old })
	top := t.TempDir()
	gitIn(t, top, "init", "-q")
	gitIn(t, top, "commit", "-q", "--allow-empty", "-m", "one")
	blob, err := hex.DecodeString(hashObjectIn(t, top, "blob", []byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	var pad []byte // ~600 bytes of entries per tree, sorted before the subtree entry "z"
	for i := 0; i < 20; i++ {
		pad = append(append(pad, []byte(fmt.Sprintf("100644 f%02d\x00", i))...), blob...)
	}
	child := ""
	for level := 0; level < 6; level++ { // jade:spawn-loop each level is a tree object that must be written
		body := append([]byte(nil), pad...)
		if child != "" {
			raw, err := hex.DecodeString(child)
			if err != nil {
				t.Fatal(err)
			}
			body = append(append(body, []byte("40000 z\x00")...), raw...)
		}
		child = hashObjectIn(t, top, "tree", body)
	}
	out, err := git(top, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", child, "-m", "big").Output()
	if err != nil {
		t.Fatal(err)
	}
	gitIn(t, top, "update-ref", "HEAD", strings.TrimSpace(string(out)))
	if _, err := Tree(top); err == nil {
		t.Fatal("Tree retained 6 trees of ~600 bytes under a 1500 byte cache budget")
	}
}
