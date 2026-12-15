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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cirun"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/stretchr/testify/require"
)

const wiringPlatform = "https://platform.example"

// The owner socket serves the CI tools, with the real workspace source and the owner
// registered; the system-service listener serves none. This is the production
// configuration, built by the function serveOwner calls.
func TestOwnerDaemonConfigServesTheCITools(t *testing.T) {
	cfg, err := ownerDaemonConfig(nil, wiringPlatform, "test", "unix:/run/user/1000/cilockd/mcp.sock", 1000)
	require.NoError(t, err)
	require.NotNil(t, cfg.CI)
	require.IsType(t, cilockd.RegisteredWorkspace{}, cfg.CI.Workspaces, "the checkout comes from the real source, not a fake")
	r, ok := cfg.CI.Runner.(*cirun.Runner)
	require.True(t, ok, "the owner socket serves a live runner, not ci-no-runner: %T", cfg.CI.Runner)
	require.True(t, filepath.IsAbs(r.Cilock), "a run executes an absolute cilock: %q", r.Cilock)
	require.Equal(t, wiringPlatform, r.Platform)
	require.NotEmpty(t, r.Profile["PATH"], "the operator's profile is the daemon's own environment")
	require.NotNil(t, r.Verify, "evidence is checked against the platform's trust")
	require.NotNil(t, r.Collections, "and listed under the run's nonce")
	require.NotNil(t, r.Stored, "and read back from the platform")
	require.NotNil(t, r.Signer)
	_, err = r.Signer()
	require.ErrorIs(t, err, errNoAgent, "with no enrolled agent a run has no signer, so none starts")
	require.True(t, cfg.Registry.Registered(mcptools.Caller{UID: "1000"}))
	require.False(t, cfg.Registry.Registered(mcptools.Caller{UID: "1001"}))
	require.False(t, cfg.Registry.Registered(mcptools.Caller{UID: "0"}))

	raw, err := cilockd.ListToolsAsServed(cfg)
	require.NoError(t, err)
	for _, name := range cilockd.CIToolNames {
		require.Contains(t, string(raw), `"`+name+`"`, "the owner socket must list %s", name)
	}
}

func TestSystemServiceConfigServesNoCITool(t *testing.T) {
	cfg, err := daemonConfig(nil, wiringPlatform, "test")
	require.NoError(t, err)
	require.Nil(t, cfg.CI)
	raw, err := cilockd.ListToolsAsServed(cfg)
	require.NoError(t, err)
	for _, name := range cilockd.CIToolNames {
		require.NotContains(t, string(raw), `"`+name+`"`)
	}
}

func wiringGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput() // #nosec G204 -- fixed test arguments
	require.NoError(t, err, string(out))
}

// The workspace source in that configuration reads the workspace the
// connection carried and refuses with ci-workspace: no workspace, a directory
// that is no checkout, and a checkout whose origin is not a GitHub repository.
func TestOwnerConfigWorkspaceSourceRefusesWhatIsNotAGitHubCheckout(t *testing.T) {
	cfg, err := ownerDaemonConfig(nil, wiringPlatform, "test", "unix:/s", 1000)
	require.NoError(t, err)
	gate := func(ctx context.Context) string {
		_, err := cfg.CI.Workspaces.Checkout(ctx, mcptools.Caller{})
		var ce *cilockd.CIError
		require.True(t, errors.As(err, &ce), "want a refusal naming a code, got %v", err)
		return ce.Code
	}
	require.Equal(t, cilockd.CodeCIWorkspace, gate(context.Background()), "no workspace on the connection")
	require.Equal(t, cilockd.CodeCIWorkspace, gate(cilockd.WithWorkspace(context.Background(), t.TempDir())), "not a git checkout")

	dir := t.TempDir()
	wiringGit(t, dir, "init", "-q")
	wiringGit(t, dir, "config", "user.email", "a@b.c")
	wiringGit(t, dir, "config", "user.name", "x")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o600))
	wiringGit(t, dir, "add", "a.txt")
	wiringGit(t, dir, "commit", "-q", "-m", "init")
	wiringGit(t, dir, "remote", "add", "origin", "https://gitlab.com/acme/api.git")
	got := gate(cilockd.WithWorkspace(context.Background(), dir))
	require.Equal(t, cilockd.CodeCIWorkspace, got, "a non-GitHub origin")
	_, err = cfg.CI.Workspaces.Checkout(cilockd.WithWorkspace(context.Background(), dir), mcptools.Caller{})
	require.True(t, strings.Contains(err.Error(), "github"), "the refusal says why: %v", err)

	wiringGit(t, dir, "remote", "set-url", "origin", "https://github.com/acme/api.git")
	w, err := cfg.CI.Workspaces.Checkout(cilockd.WithWorkspace(context.Background(), dir), mcptools.Caller{})
	require.NoError(t, err)
	require.Equal(t, "acme/api", w.Repo)
	require.True(t, w.Clean, "a fresh commit is the committed tree")
}
