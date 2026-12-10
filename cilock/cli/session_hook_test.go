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
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/agenthook"
)

// TestSessionHookInstallsAndUninstalls: install writes the hook where git runs
// it and says so, a second install changes nothing, and uninstall removes it.
func TestSessionHookInstallsAndUninstalls(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "gitconfig"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_COUNT", "0") // a caller's core.hooksPath must not send the hook elsewhere
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	// A test run from a git hook inherits the caller's repository: clear it.
	for _, v := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"} {
		t.Setenv(v, "")
		require.NoError(t, os.Unsetenv(v))
	}
	repo := t.TempDir()
	out, err := exec.Command("git", "-C", repo, "init", "-q").CombinedOutput()
	require.NoError(t, err, string(out))
	hook := filepath.Join(repo, ".git", "hooks", agenthook.CommitHookName)
	run := func(action string) string {
		cmd := New()
		cmd.SetArgs([]string{"session", "hook", action, "--workingdir", repo})
		var stdout bytes.Buffer
		cmd.SetOut(&stdout)
		cmd.SetErr(&bytes.Buffer{})
		require.NoError(t, cmd.Execute())
		return stdout.String()
	}
	require.Contains(t, run("install"), "updated")
	b, err := os.ReadFile(hook) // #nosec G304 -- test file
	require.NoError(t, err)
	require.Equal(t, agenthook.CommitHook, string(b))
	require.Contains(t, run("install"), "already up to date")
	require.Contains(t, run("uninstall"), "updated")
	_, err = os.Lstat(hook)
	require.True(t, os.IsNotExist(err), "uninstall left the hook")
}
