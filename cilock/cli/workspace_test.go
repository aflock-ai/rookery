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
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// runCobra executes cmd with args and returns its stdout and stderr.
func runCobra(t *testing.T, cmd *cobra.Command, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), errOut.String(), err
}

// repoWith chdirs into a fresh directory holding the given files.
func repoWith(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644))
	}
	t.Chdir(dir)
}

const goRepo = "module m\n\ngo 1.26.4\n"

func TestWorkspaceInitIsRegistered(t *testing.T) {
	cmd, _, err := New().Find([]string{"workspace", "init"})
	require.NoError(t, err)
	require.Equal(t, "init", cmd.Name())
	require.NotNil(t, cmd.Flags().Lookup("dry-run"))
	require.NotNil(t, cmd.Flags().Lookup("force"))
}

func TestWorkspaceInitDryRunPrintsAndWritesNothing(t *testing.T) {
	repoWith(t, map[string]string{"go.mod": goRepo})
	out, errOut, err := runCobra(t, WorkspaceCmd(), "init", "--dry-run")
	require.NoError(t, err)
	require.Contains(t, out, "pkgs.go_1_26")
	require.Contains(t, errOut, "go 1.26.4 (go.mod go) -> go_1_26")
	require.NoDirExists(t, ".cilock")
}

func TestWorkspaceInitWritesTheDryRunBytes(t *testing.T) {
	repoWith(t, map[string]string{"go.mod": goRepo})
	dry, _, err := runCobra(t, WorkspaceCmd(), "init", "--dry-run")
	require.NoError(t, err)

	out, _, err := runCobra(t, WorkspaceCmd(), "init")
	require.NoError(t, err)
	require.Contains(t, out, filepath.Join(".cilock", "flake.nix"))
	got, err := os.ReadFile(filepath.Join(".cilock", "flake.nix"))
	require.NoError(t, err)
	require.Equal(t, dry, string(got))
	entries, err := os.ReadDir(".cilock")
	require.NoError(t, err)
	require.Len(t, entries, 1, "no temporary file is left beside the flake")
}

func TestWorkspaceInitRefusesToOverwriteWithoutForce(t *testing.T) {
	repoWith(t, map[string]string{"go.mod": goRepo})
	require.NoError(t, os.Mkdir(".cilock", 0o755))
	path := filepath.Join(".cilock", "flake.nix")
	require.NoError(t, os.WriteFile(path, []byte("mine\n"), 0o644))

	_, _, err := runCobra(t, WorkspaceCmd(), "init")
	require.ErrorContains(t, err, "already exists")
	require.Equal(t, exitUsage, exitCodeFor(err))
	got, _ := os.ReadFile(path)
	require.Equal(t, "mine\n", string(got))

	// --dry-run never trips on the existing file.
	_, _, err = runCobra(t, WorkspaceCmd(), "init", "--dry-run")
	require.NoError(t, err)

	_, _, err = runCobra(t, WorkspaceCmd(), "init", "--force")
	require.NoError(t, err)
	got, _ = os.ReadFile(path)
	require.Contains(t, string(got), "pkgs.go_1_26")
}

func TestWorkspaceInitForceReplacesASymlinkInsteadOfFollowingIt(t *testing.T) {
	repoWith(t, map[string]string{"go.mod": goRepo})
	require.NoError(t, os.Mkdir(".cilock", 0o755))
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.WriteFile(victim, []byte("keep\n"), 0o644))
	path := filepath.Join(".cilock", "flake.nix")
	require.NoError(t, os.Symlink(victim, path))

	_, _, err := runCobra(t, WorkspaceCmd(), "init")
	require.ErrorContains(t, err, "already exists")

	_, _, err = runCobra(t, WorkspaceCmd(), "init", "--force")
	require.NoError(t, err)
	got, _ := os.ReadFile(victim)
	require.Equal(t, "keep\n", string(got), "the symlink target must not be written through")
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, fi.Mode().IsRegular())
}

func TestWorkspaceInitRefusesWhenDotCilockIsAFile(t *testing.T) {
	repoWith(t, map[string]string{"go.mod": goRepo, ".cilock": "x"})
	_, _, err := runCobra(t, WorkspaceCmd(), "init")
	require.ErrorContains(t, err, "not a directory")
}

func TestWorkspaceInitNothingDetectableWritesNothing(t *testing.T) {
	repoWith(t, map[string]string{"README.md": "hi"})
	for _, args := range [][]string{{"init"}, {"init", "--dry-run"}} {
		cmd := WorkspaceCmd()
		cmd.SilenceUsage = true
		out, _, err := runCobra(t, cmd, args...)
		require.ErrorContains(t, err, "no pinned toolchain version found")
		require.Equal(t, exitNoInput, exitCodeFor(err))
		require.Empty(t, out)
	}
	require.NoDirExists(t, ".cilock")
}

func TestWorkspaceInitOnlyUnmappableSaysSoAndWritesNothing(t *testing.T) {
	repoWith(t, map[string]string{"go.mod": "module m\ngo 1.25.0\n"})
	_, errOut, err := runCobra(t, WorkspaceCmd(), "init")
	require.ErrorContains(t, err, "could be mapped")
	require.Contains(t, errOut, "could not map go 1.25.0 (go.mod go)")
	require.NoDirExists(t, ".cilock")
}

func TestWorkspaceInitReportsUnmappedAlongsideMapped(t *testing.T) {
	repoWith(t, map[string]string{"go.mod": goRepo, ".nvmrc": "lts/*\n"})
	out, errOut, err := runCobra(t, WorkspaceCmd(), "init", "--dry-run")
	require.NoError(t, err)
	require.Contains(t, errOut, "could not map node lts/* (.nvmrc)")
	require.NotContains(t, out, "nodejs")
}

func TestWorkspaceInitDoesNotReadThroughASymlinkOutOfTheRepository(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(secret, []byte("ghp_supersecretvalue\n"), 0o600))
	repoWith(t, map[string]string{"go.mod": goRepo})
	require.NoError(t, os.Symlink(secret, ".nvmrc"))

	out, errOut, err := runCobra(t, WorkspaceCmd(), "init", "--dry-run")
	require.NoError(t, err)
	require.NotContains(t, out+errOut, "ghp_supersecretvalue")
	require.Contains(t, errOut, "could not map node (.nvmrc)")
}
