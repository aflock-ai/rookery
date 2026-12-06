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
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/githook"
	"github.com/stretchr/testify/require"
)

func TestGitHooksInstallAndUninstall(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hooks")
	orig := resolveHooksDir
	t.Cleanup(func() { resolveHooksDir = orig })
	resolveHooksDir = func(context.Context) (string, error) { return dir, nil }

	out, _, err := runCobra(t, gitHooksCmd(), "install")
	require.NoError(t, err)
	require.Contains(t, out, string(githook.ActionWrote))
	b, err := os.ReadFile(filepath.Join(dir, githook.HookName))
	require.NoError(t, err)
	require.Equal(t, githook.Script, string(b))

	out, _, err = runCobra(t, gitHooksCmd(), "uninstall")
	require.NoError(t, err)
	require.Contains(t, out, string(githook.ActionRemoved))
}

// The real resolver names core.hooksPath when it is set, as an absolute path.
func TestResolveHooksDirHonoursHooksPath(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	repo := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	git("init", "-q")
	t.Chdir(repo)
	got, err := resolveHooksDir(context.Background())
	require.NoError(t, err)
	want, err := filepath.EvalSymlinks(filepath.Join(repo, ".git", "hooks"))
	require.NoError(t, err)
	gotReal, err := filepath.EvalSymlinks(got)
	require.NoError(t, err)
	require.Equal(t, want, gotReal)

	git("config", "core.hooksPath", ".githooks")
	got, err = resolveHooksDir(context.Background())
	require.NoError(t, err)
	require.True(t, filepath.IsAbs(got), got)
	require.Equal(t, ".githooks", filepath.Base(got))
}

func TestGitHooksNotesASharedHooksDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hooks")
	orig, origShared := resolveHooksDir, hooksDirShared
	t.Cleanup(func() { resolveHooksDir, hooksDirShared = orig, origShared })
	resolveHooksDir = func(context.Context) (string, error) { return dir, nil }
	hooksDirShared = func(context.Context, string) (bool, error) { return true, nil }
	_, stderr, err := runCobra(t, gitHooksCmd(), "install")
	require.NoError(t, err)
	require.Contains(t, stderr, "every repository that uses that directory")
}
