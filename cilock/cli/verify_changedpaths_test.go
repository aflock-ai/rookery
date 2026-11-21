// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/classmap"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/require"
)

func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

// headSubject is the --subjects value that names the repository's HEAD.
func headSubject(t *testing.T, dir string) []string {
	t.Helper()
	return []string{"sha1:" + gitT(t, dir, "rev-parse", "HEAD")}
}

func writeRepoFile(t *testing.T, dir, rel, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
	require.NoError(t, os.WriteFile(p, []byte(body), mode)) //nolint:gosec // test fixture
	require.NoError(t, os.Chmod(p, mode))                   //nolint:gosec // test fixture
}

// changeRepo builds main with a few files, then a feature branch that adds,
// modifies, deletes, renames and chmods one file each.
func changeRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitT(t, dir, "init")
	writeRepoFile(t, dir, "mod.txt", "one\n", 0o644)
	writeRepoFile(t, dir, "del.txt", "gone\n", 0o644)
	writeRepoFile(t, dir, "auth/old.go", "package auth\n// a long enough body to be a rename target\nfunc f() {}\n", 0o644)
	writeRepoFile(t, dir, "run.sh", "#!/bin/sh\n", 0o644)
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-m", "base")
	gitT(t, dir, "checkout", "-b", "feature")
	writeRepoFile(t, dir, "new.txt", "new\n", 0o644)
	writeRepoFile(t, dir, "mod.txt", "two\n", 0o644)
	gitT(t, dir, "rm", "del.txt")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "misc"), 0o750))
	gitT(t, dir, "mv", "auth/old.go", "misc/moved.go")
	writeRepoFile(t, dir, "run.sh", "#!/bin/sh\n", 0o755)
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-m", "feature")
	// The base moves on after the branch point: its change is not ours.
	gitT(t, dir, "checkout", "main")
	writeRepoFile(t, dir, "later.txt", "later\n", 0o644)
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-m", "main moves on")
	gitT(t, dir, "checkout", "feature")
	return dir
}

func TestDeriveChangedPaths(t *testing.T) {
	dir := changeRepo(t)
	obs, rep := deriveChangedPaths(context.Background(), dir, "main", headSubject(t, dir))
	require.True(t, obs.Complete)
	got := map[string]classmap.Change{}
	for _, c := range obs.Changes {
		got[c.Path] = c
	}
	require.Len(t, got, 5, "later.txt belongs to main after the merge-base, so it is not in the list: %v", obs.Changes)
	require.Equal(t, "A", got["new.txt"].Status)
	require.Equal(t, "M", got["mod.txt"].Status)
	require.Equal(t, "D", got["del.txt"].Status)
	require.Equal(t, "M", got["run.sh"].Status, "a mode change is a changed path")
	require.Equal(t, classmap.Change{Path: "misc/moved.go", OldPath: "auth/old.go", Status: "R"}, got["misc/moved.go"])
	require.Equal(t, ChangeListDerived, rep.Source)
	require.Equal(t, gitT(t, dir, "merge-base", "HEAD", "main"), rep.Base)
	require.Equal(t, gitT(t, dir, "rev-parse", "HEAD"), rep.Head)
	require.True(t, rep.Complete)
	require.Equal(t, 5, rep.Count)
}

func TestDeriveChangedPathsTypeChange(t *testing.T) {
	dir := t.TempDir()
	gitT(t, dir, "init")
	writeRepoFile(t, dir, "f", "x\n", 0o644)
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-m", "base")
	gitT(t, dir, "checkout", "-b", "feature")
	require.NoError(t, os.Remove(filepath.Join(dir, "f")))
	require.NoError(t, os.Symlink("elsewhere", filepath.Join(dir, "f")))
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-m", "symlink")
	obs, _ := deriveChangedPaths(context.Background(), dir, "main", headSubject(t, dir))
	require.True(t, obs.Complete)
	require.Equal(t, []classmap.Change{{Path: "f", Status: "T"}}, obs.Changes)
}

func TestDeriveChangedPathsNonUTF8AndSpacesPaths(t *testing.T) {
	dir := t.TempDir()
	gitT(t, dir, "init")
	writeRepoFile(t, dir, "a.txt", "x\n", 0o644)
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-m", "base")
	gitT(t, dir, "checkout", "-b", "feature")
	writeRepoFile(t, dir, "dir with space/naïve\tname.go", "x\n", 0o644)
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-m", "odd")
	obs, _ := deriveChangedPaths(context.Background(), dir, "main", headSubject(t, dir))
	require.Equal(t, []classmap.Change{{Path: "dir with space/naïve\tname.go", Status: "A"}}, obs.Changes)
}

func TestDeriveChangedPathsIncomplete(t *testing.T) {
	t.Run("unknown base ref", func(t *testing.T) {
		dir := changeRepo(t)
		obs, rep := deriveChangedPaths(context.Background(), dir, "no-such-ref", headSubject(t, dir))
		require.False(t, obs.Complete)
		require.False(t, rep.Complete)
		require.NotEmpty(t, rep.Reason)
	})
	t.Run("not a repository", func(t *testing.T) {
		obs, rep := deriveChangedPaths(context.Background(), t.TempDir(), "main", nil)
		require.False(t, obs.Complete)
		require.NotEmpty(t, rep.Reason)
	})
	t.Run("unrelated histories have no merge-base", func(t *testing.T) {
		dir := changeRepo(t)
		gitT(t, dir, "checkout", "--orphan", "island")
		writeRepoFile(t, dir, "x", "x\n", 0o644)
		gitT(t, dir, "add", "x")
		gitT(t, dir, "commit", "-m", "island")
		obs, _ := deriveChangedPaths(context.Background(), dir, "main", headSubject(t, dir))
		require.False(t, obs.Complete)
	})
	t.Run("a base ref that resolves to HEAD is not a change list", func(t *testing.T) {
		dir := changeRepo(t)
		for _, base := range []string{"HEAD", "HEAD~0", "feature", gitT(t, dir, "rev-parse", "HEAD")} {
			obs, rep := deriveChangedPaths(context.Background(), dir, base, headSubject(t, dir))
			require.False(t, obs.Complete, base)
			require.False(t, rep.Complete, base)
			require.Contains(t, rep.Reason, "resolves to HEAD", base)
			require.Empty(t, obs.Changes, base)
		}
	})
	t.Run("a base ref that looks like a flag is refused as data", func(t *testing.T) {
		dir := changeRepo(t)
		obs, _ := deriveChangedPaths(context.Background(), dir, "--output=/tmp/pwned", headSubject(t, dir))
		require.False(t, obs.Complete)
	})
}

func TestDefaultBaseRef(t *testing.T) {
	dir := changeRepo(t)
	// No remote: nothing to default to.
	_, ok := defaultBaseRef(context.Background(), dir)
	require.False(t, ok)
	gitT(t, dir, "update-ref", "refs/remotes/origin/main", "main")
	gitT(t, dir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	ref, ok := defaultBaseRef(context.Background(), dir)
	require.True(t, ok)
	require.Equal(t, "refs/remotes/origin/main", ref)
}

func TestClassScopeFromFlagsDerive(t *testing.T) {
	dir := changeRepo(t)
	t.Chdir(dir)
	m := writeTemp(t, "map.json", `{"entries":[{"pattern":"auth/**","classes":["critical"]}]}`)
	scope, rep, err := classScopeFromFlags(context.Background(), options.VerifyOptions{ClassMapPath: m, ChangedPaths: true, BaseRef: "main", AdditionalSubjects: headSubject(t, dir)})
	require.NoError(t, err)
	require.Equal(t, []string{"critical"}, scope.Classes, "the rename out of auth/ is caught through its old path")
	require.False(t, scope.Incomplete)
	require.Equal(t, ChangeListDerived, rep.Source)
	require.False(t, rep.Unverified())

	// No usable base: every class applies.
	scope, rep, err = classScopeFromFlags(context.Background(), options.VerifyOptions{ClassMapPath: m, ChangedPaths: true, BaseRef: "nope", AdditionalSubjects: headSubject(t, dir)})
	require.NoError(t, err)
	require.True(t, scope.Incomplete)
	require.Equal(t, []string{"critical"}, scope.Classes)
	require.False(t, rep.Complete)
}

func TestUnverifiedChangedPathsWarnsAndMarks(t *testing.T) {
	m := writeTemp(t, "map.json", testClassMap)
	c := writeTemp(t, "c.json", `{"complete":true,"changes":[{"path":"README.md"}]}`)
	var warned string
	prev := warnUnverifiedChangeList
	warnUnverifiedChangeList = func(msg string) { warned = msg }
	t.Cleanup(func() { warnUnverifiedChangeList = prev })
	_, rep, err := classScopeFromFlags(context.Background(), options.VerifyOptions{ClassMapPath: m, UnverifiedChangedPathsPath: c})
	require.NoError(t, err)
	require.Contains(t, warned, "UNVERIFIED")
	require.Contains(t, warned, "party being verified")
	require.True(t, rep.Unverified())
	require.Equal(t, ChangeListUnverified, rep.Source)
}

// The list describes HEAD, so HEAD must be the commit under verification.
func TestDeriveRefusesAHeadNobodyNamed(t *testing.T) {
	dir := changeRepo(t)
	head := gitT(t, dir, "rev-parse", "HEAD")
	base := gitT(t, dir, "rev-parse", "main")
	for name, subjects := range map[string][]string{
		"no subjects":             nil,
		"the base commit":         {"sha1:" + base},
		"an artifact digest only": {"sha256:" + strings.Repeat("ab", 32)},
		"a short head":            {"sha1:" + head[:12]},
		"head under a wrong algo": {"md5:" + head},
	} {
		obs, rep := deriveChangedPaths(context.Background(), dir, "main", subjects)
		require.False(t, obs.Complete, name)
		require.Contains(t, rep.Reason, "not bound to the commit under verification", name)
	}
	obs, _ := deriveChangedPaths(context.Background(), dir, "main", []string{"SHA1:" + head})
	require.False(t, obs.Complete, "the algorithm name is case-exact")
	obs, _ = deriveChangedPaths(context.Background(), dir, "main", []string{"sha256:" + strings.Repeat("ab", 32), "sha1:" + strings.ToUpper(head)})
	require.True(t, obs.Complete, "the hex is compared case-folded")
}

// Repository configuration must not narrow the list: diff.relative from a
// subdirectory drops changes outside it, diff.ignoreSubmodules hides a
// submodule update. Neither may leave a list marked complete.
func TestDeriveIgnoresDiffConfigThatHidesChanges(t *testing.T) {
	dir := changeRepo(t)
	gitT(t, dir, "config", "diff.relative", "true")
	gitT(t, dir, "config", "diff.ignoreSubmodules", "all")
	gitT(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", 40)+",vendor/sub")
	gitT(t, dir, "commit", "-m", "bump a submodule")
	sub := filepath.Join(dir, "misc")
	obs, _ := deriveChangedPaths(context.Background(), sub, "main", headSubject(t, dir))
	require.True(t, obs.Complete)
	got := map[string]bool{}
	for _, c := range obs.Changes {
		got[c.Path] = true
	}
	require.True(t, got["new.txt"], "a change outside the working subdirectory is kept at its root path: %v", obs.Changes)
	require.True(t, got["vendor/sub"], "a submodule update is a changed path: %v", obs.Changes)
}

// A replacement ref can make git read another commit's tree under HEAD's id.
// The derived list must describe the real commit.
func TestDeriveIgnoresReplacementObjects(t *testing.T) {
	dir := changeRepo(t)
	head := gitT(t, dir, "rev-parse", "HEAD")
	mb := gitT(t, dir, "merge-base", "HEAD", "main")
	// A commit with HEAD's parent and the BASE tree: replacing HEAD with it
	// makes base..head look empty.
	fake := gitT(t, dir, "commit-tree", mb+"^{tree}", "-p", gitT(t, dir, "rev-parse", "HEAD^"), "-m", "fake")
	gitT(t, dir, "replace", head, fake)
	obs, _ := deriveChangedPaths(context.Background(), dir, "main", []string{"sha1:" + head})
	require.True(t, obs.Complete)
	require.NotEmpty(t, obs.Changes, "the replacement hid the real change")
}
