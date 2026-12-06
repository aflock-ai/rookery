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

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/workstamp"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// withGitDir points the work and stamp commands at dir (or at an error) for
// one test.
func withGitDir(t *testing.T, dir string, err error) {
	t.Helper()
	orig := resolveGitDir
	t.Cleanup(func() { resolveGitDir = orig })
	resolveGitDir = func(context.Context) (string, error) { return dir, err }
	origCfg := readMessageConfig
	t.Cleanup(func() { readMessageConfig = origCfg })
	readMessageConfig = func(context.Context) workstamp.Message { return workstamp.Message{} }
}

func runCobra(t *testing.T, cmd *cobra.Command, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), errOut.String(), err
}

func TestWorkDeclareShowClear(t *testing.T) {
	gitDir := t.TempDir()
	withGitDir(t, gitDir, nil)

	out, _, err := runCobra(t, WorkCmd(), "show")
	require.NoError(t, err)
	require.Contains(t, out, "No work declared")

	_, _, err = runCobra(t, WorkCmd(), "declare", "ENG-123")
	require.NoError(t, err)
	got, err := workstamp.Declared(gitDir)
	require.NoError(t, err)
	require.Equal(t, "ENG-123", got)

	out, _, err = runCobra(t, WorkCmd(), "show")
	require.NoError(t, err)
	require.Equal(t, "ENG-123\n", out)

	_, _, err = runCobra(t, WorkCmd(), "clear")
	require.NoError(t, err)
	got, err = workstamp.Declared(gitDir)
	require.NoError(t, err)
	require.Equal(t, "", got)
}

func TestWorkDeclareRefusesABadKey(t *testing.T) {
	withGitDir(t, t.TempDir(), nil)
	_, _, err := runCobra(t, WorkCmd(), "declare", "not a key")
	require.Error(t, err)
}

func TestWorkDeclareOutsideARepositoryFails(t *testing.T) {
	withGitDir(t, "", errors.New("not a git repository"))
	_, _, err := runCobra(t, WorkCmd(), "declare", "ENG-1")
	require.ErrorContains(t, err, "not a git repository")
}

func msgFile(t *testing.T, body string) string {
	t.Helper()
	t.Setenv("GIT_EDITOR", noEditor)
	p := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	return string(b)
}

func TestGitStampAddsTheDeclaredWork(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	gitDir := t.TempDir()
	require.NoError(t, workstamp.Declare(gitDir, "#42"))
	withGitDir(t, gitDir, nil)
	p := msgFile(t, "fix: x\n")
	_, stderr, err := runCobra(t, gitStampCmd(), p, "message")
	require.NoError(t, err)
	require.Empty(t, stderr)
	require.Equal(t, "fix: x\n\nWork: #42\n", readFile(t, p))
}

func TestGitStampWithNothingDeclaredChangesNothing(t *testing.T) {
	withGitDir(t, t.TempDir(), nil)
	p := msgFile(t, "fix: x\n")
	_, stderr, err := runCobra(t, gitStampCmd(), p, "message")
	require.NoError(t, err)
	require.Empty(t, stderr)
	require.Equal(t, "fix: x\n", readFile(t, p))
}

// The hook must never stop a commit: every failure is one stderr line and a
// zero exit, with the message left as it was.
func TestGitStampNeverFailsTheCommit(t *testing.T) {
	t.Run("outside a repository", func(t *testing.T) {
		withGitDir(t, "", errors.New("not a git repository"))
		p := msgFile(t, "fix: x\n")
		_, stderr, err := runCobra(t, gitStampCmd(), p, "commit", "HEAD")
		require.NoError(t, err)
		require.Contains(t, stderr, "not stamped")
		require.Equal(t, "fix: x\n", readFile(t, p))
	})
	t.Run("unreadable declaration", func(t *testing.T) {
		gitDir := t.TempDir()
		decl := filepath.Join(gitDir, filepath.FromSlash(workstamp.DeclarationPath))
		require.NoError(t, os.MkdirAll(filepath.Dir(decl), 0o750))
		require.NoError(t, os.WriteFile(decl, []byte("ENG-1\nEvil: yes\n"), 0o600))
		withGitDir(t, gitDir, nil)
		p := msgFile(t, "fix: x\n")
		_, stderr, err := runCobra(t, gitStampCmd(), p, "message")
		require.NoError(t, err)
		require.Contains(t, stderr, "not stamped")
		require.Equal(t, "fix: x\n", readFile(t, p))
	})
	t.Run("missing message file", func(t *testing.T) {
		gitDir := t.TempDir()
		require.NoError(t, workstamp.Declare(gitDir, "ENG-1"))
		withGitDir(t, gitDir, nil)
		t.Setenv("GIT_EDITOR", noEditor)
		_, stderr, err := runCobra(t, gitStampCmd(), filepath.Join(t.TempDir(), "absent"), "message")
		require.NoError(t, err)
		require.Contains(t, stderr, "not stamped")
	})
}

// A commit that opens the editor is left alone: a trailer there could turn
// an abandoned message into a commit.
func TestGitStampLeavesEditorCommitsAlone(t *testing.T) {
	gitDir := t.TempDir()
	require.NoError(t, workstamp.Declare(gitDir, "ENG-1"))
	withGitDir(t, gitDir, nil)
	p := msgFile(t, "draft\n# Please enter the commit message\n")
	for _, editor := range []string{"vi", ""} {
		t.Setenv("GIT_EDITOR", editor)
		_, stderr, err := runCobra(t, gitStampCmd(), p, "message")
		require.NoError(t, err)
		require.Empty(t, stderr)
		require.Equal(t, "draft\n# Please enter the commit message\n", readFile(t, p))
	}
}

// A person who sets GIT_EDITOR=: and runs plain `git commit` gets git's
// template; it is never stamped, so git still aborts the empty commit.
func TestGitStampLeavesTheTemplateAloneEvenWithAColonEditor(t *testing.T) {
	gitDir := t.TempDir()
	require.NoError(t, workstamp.Declare(gitDir, "ENG-1"))
	withGitDir(t, gitDir, nil)
	tmpl := "\n# Please enter the commit message\n#\n# Changes to be committed:\n#\tmodified:   a\n"
	for _, args := range [][]string{{}, {"template"}} {
		p := msgFile(t, tmpl)
		_, stderr, err := runCobra(t, gitStampCmd(), append([]string{p}, args...)...)
		require.NoError(t, err)
		require.Empty(t, stderr)
		require.Equal(t, tmpl, readFile(t, p))
	}
}

// A message made only of comment-marker lines is committed unstamped: whether
// git keeps it depends on a cleanup mode the hook cannot see. Documented in
// the command help and the CLI reference.
func TestGitStampLeavesACommentOnlyMessageUnstamped(t *testing.T) {
	gitDir := t.TempDir()
	require.NoError(t, workstamp.Declare(gitDir, "ENG-1"))
	withGitDir(t, gitDir, nil)
	p := msgFile(t, "#42 Fix login\n")
	_, stderr, err := runCobra(t, gitStampCmd(), p, "message")
	require.NoError(t, err)
	require.Empty(t, stderr)
	require.Equal(t, "#42 Fix login\n", readFile(t, p))
}

// The comment marker is core.commentString or core.commentChar, whichever git
// reads last.
func TestReadMessageConfigTakesTheLastCommentSetting(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	// No repository variable from an enclosing hook may point these
	// commands at another repository.
	for _, v := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"} {
		t.Setenv(v, "")
		require.NoError(t, os.Unsetenv(v))
	}
	repo := t.TempDir()
	git := func(args ...string) {
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	git("init", "-q")
	t.Chdir(repo)
	require.Equal(t, "", readMessageConfig(context.Background()).CommentChar)
	git("config", "core.commentChar", ";")
	git("config", "core.commentString", "//")
	require.Equal(t, "//", readMessageConfig(context.Background()).CommentChar)
	git("config", "core.commentString", "# ")
	require.Equal(t, "# ", readMessageConfig(context.Background()).CommentChar, "a trailing space is part of the marker")
}
