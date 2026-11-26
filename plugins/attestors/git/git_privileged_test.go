// jade:ring local
// Copyright 2026 The Aflock Authors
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

package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/gitchanges"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A repository's owner can make an ordinary `git status` run commands of
// their choosing: core.fsmonitor, a clean filter mapped from
// .git/info/attributes, and a post-index-change hook under core.hooksPath.
// jade mint's push-build wrapper runs cilock as root in a worktree the ci user
// owns, so if the attestor execs git there, ci runs code as root. This builds
// such a repository, shows that unprivileged git does run all three, and then
// pins that as root the attestor runs none of them, execs no git at all, and
// records a go-git status. The clean filter rewrites bytes, so git calls a
// worktree file clean that differs from its blob; the go-git status root
// signs applies no filter and reports that file modified.
func TestRootAttestorRunsNoRepositoryCommands(t *testing.T) {
	requireGitBinary(t)

	dir := t.TempDir()
	marks := t.TempDir()
	scripts := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(scripts, name)
		require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755)) //nolint:gosec // a test hook must be executable
		return p
	}
	fsmonitor := script("fsmonitor", `touch "`+marks+`/fsmonitor"; exit 1`)
	clean := script("clean", `touch "`+marks+`/clean"; tr a-z A-Z`)
	realGit, err := exec.LookPath("git")
	require.NoError(t, err)
	shim := filepath.Join(scripts, "bin")
	require.NoError(t, os.Mkdir(shim, 0o755)) //nolint:gosec // a PATH directory
	require.NoError(t, os.WriteFile(filepath.Join(shim, "git"),
		[]byte("#!/bin/sh\ntouch \""+marks+"/exec\"\nexec \""+realGit+"\" \"$@\"\n"), 0o755)) //nolint:gosec // a test shim must be executable
	hooks := filepath.Join(scripts, "hooks")
	require.NoError(t, os.Mkdir(hooks, 0o755)) //nolint:gosec // a hooks directory
	require.NoError(t, os.WriteFile(filepath.Join(hooks, "post-index-change"),
		[]byte("#!/bin/sh\ntouch \""+marks+"/hook\"\n"), 0o755)) //nolint:gosec // a test hook must be executable

	runGitOrFail(t, dir, "init")
	runGitOrFail(t, dir, "config", "user.email", "t@example.test")
	runGitOrFail(t, dir, "config", "user.name", "t")
	// The filter is in place before the commit, so the blob holds "HI" while
	// the worktree holds "hi".
	runGitOrFail(t, dir, "config", "filter.x.clean", `"`+clean+`"`) // git runs it through the shell
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".git", "info", "attributes"), []byte("f.txt filter=x\n"), 0o600))
	f := filepath.Join(dir, "f.txt")
	require.NoError(t, os.WriteFile(f, []byte("hi\n"), 0o600))
	runGitOrFail(t, dir, "add", "f.txt")
	runGitOrFail(t, dir, "-c", "commit.gpgsign=false", "commit", "-m", "c1")
	require.Equal(t, "HI", runGitOrFail(t, dir, "cat-file", "-p", "HEAD:f.txt"))
	runGitOrFail(t, dir, "config", "core.fsmonitor", fsmonitor)
	runGitOrFail(t, dir, "config", "core.hooksPath", hooks)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "u.txt"), []byte("new\n"), 0o600))
	head := runGitOrFail(t, dir, "rev-parse", "HEAD")
	t.Setenv("PATH", shim+string(os.PathListSeparator)+os.Getenv("PATH"))

	// A new mtime with the same bytes makes git re-read f.txt through the
	// clean filter and rewrite the index, which runs post-index-change.
	touch := func() {
		later := time.Now().Add(time.Hour)
		require.NoError(t, os.Chtimes(f, later, later))
		for _, m := range []string{"fsmonitor", "clean", "hook", "exec"} {
			_ = os.Remove(filepath.Join(marks, m))
		}
	}
	attest := func() *Attestor {
		a := New()
		ctx, err := attestation.NewContext("test", []attestation.Attestor{a}, attestation.WithWorkingDir(dir))
		require.NoError(t, err)
		require.NoError(t, a.Attest(ctx))
		return a
	}

	// Control: unprivileged, the attestor execs git and git runs all three.
	// Without this the assertion below could pass on a git that never would.
	geteuid = func() int { return 1000 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	touch()
	a := attest()
	require.Equal(t, "go-git+git-bin", a.GitTool)
	require.NotContains(t, a.Status, "f.txt", "git, through the clean filter, calls f.txt clean")
	for _, m := range []string{"fsmonitor", "clean", "hook", "exec"} {
		require.FileExists(t, filepath.Join(marks, m), "unprivileged git status must run the repository's %s, or this test proves nothing", m)
	}

	geteuid = func() int { return 0 }
	touch()
	a = attest()
	for _, m := range []string{"fsmonitor", "clean", "hook", "exec"} {
		assert.NoFileExists(t, filepath.Join(marks, m), "as root the attestor ran the repository's %s", m)
	}
	assert.Equal(t, "go-git", a.GitTool, "a root run records its status as go-git's")
	assert.Empty(t, a.GitBinPath, "a root run execs no git binary, so records none")
	assert.Empty(t, a.GitBinHash)
	assert.Equal(t, Status{Worktree: "untracked", Staging: "untracked"}, a.Status["u.txt"], "the go-git status still records the untracked file")
	assert.Equal(t, Status{Worktree: "modified", Staging: "unmodified"}, a.Status["f.txt"],
		"root signs the raw worktree bytes, which differ from the blob; no filter disguises them")

	// The changes attestor's thin-pack prediction execs git too; as root it
	// answers nil, which carries every head tree.
	oid, err := gitchanges.ParseOID(head)
	require.NoError(t, err)
	touch()
	assert.Nil(t, packObjects(dir, oid))
	for _, m := range []string{"fsmonitor", "clean", "hook", "exec"} {
		assert.NoFileExists(t, filepath.Join(marks, m))
	}
}
