//go:build linux

// jade:ring local

package nodeinstall

import (
	"bytes"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

const agent1DropIn = "/etc/systemd/system/cilock-agent@agent1.service.d"

// setupHost is what install plus setup leave: the boundary, the node's state and runtime
// directories, the two install accounts, and agent1 with its drop-in and a workspace that has
// content. No node process is left (pgrep exits 1).
func setupHost(t *testing.T) *fakeHost {
	t.Helper()
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	f.mkfile(t, NodeStateDir+"/node.json", "{}")
	f.mkfile(t, NodeStateDir+"/agent/agent-credentials.json", "{}")
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, NodeRuntimeDir), 0o755))
	f.agent(t, "agent1", "/srv/agent1")
	f.mkfile(t, "/srv/agent1/build.log", "x")
	users := map[string]bool{"cilock-node": true, "cilock-noagent": true, "agent1": true}
	f.LookupUser = func(name string) (*user.User, error) {
		if users[name] {
			return &user.User{Username: name}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	f.failed["pgrep"] = true
	f.calls = nil
	return f
}

func (f *fakeHost) mkfile(t *testing.T, p, data string) {
	t.Helper()
	full := filepath.Join(f.Root, p)
	require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
	require.NoError(t, os.WriteFile(full, []byte(data), 0o600))
}

// agent writes the drop-in enable-agent writes for name and makes its workspace.
func (f *fakeHost) agent(t *testing.T, name, workspace string) {
	t.Helper()
	dropin, err := nodeunit.RenderDropIn(nodeunit.AgentSpec{User: name, Workspace: workspace})
	require.NoError(t, err)
	p, err := nodeunit.DropInPath(name)
	require.NoError(t, err)
	f.mkfile(t, p, dropin)
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, workspace), 0o750))
}

func (f *fakeHost) exists(p string) bool {
	_, err := os.Lstat(filepath.Join(f.Root, p))
	return err == nil
}

// lineWith is the one output line naming what, which must also carry command.
func lineWith(t *testing.T, out, what, command string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, what+" ") && strings.Contains(l, command) {
			return l
		}
	}
	require.Failf(t, "no line names it with its command", "%q with %q in:\n%s", what, command, out)
	return ""
}

// noAccountTouched fails on any call that would delete an account.
func noAccountTouched(t *testing.T, calls []string) {
	t.Helper()
	for _, c := range calls {
		require.NotContains(t, c, "userdel", "uninstall deleted an account")
	}
}

func TestUninstallRemovesNoStateOrAccountAndPrintsEachWithItsCommand(t *testing.T) {
	f := setupHost(t)
	var out bytes.Buffer
	require.NoError(t, Uninstall(f.Host, &out, false))

	for _, p := range []string{PolkitRulePath, nodeunit.TemplatePath, nodeunit.ShimPath} {
		require.False(t, f.exists(p), "boundary file %s left", p)
	}
	for _, p := range []string{NodeStateDir + "/node.json", NodeRuntimeDir, "/srv/agent1/build.log", agent1DropIn} {
		require.True(t, f.exists(p), "%s removed without --purge", p)
	}
	noAccountTouched(t, f.calls)
	s := out.String()
	require.Contains(t, lineWith(t, s, NodeStateDir, "rm -rf "+NodeStateDir), "node.json")
	lineWith(t, s, NodeRuntimeDir, "rm -rf "+NodeRuntimeDir)
	lineWith(t, s, "account cilock-node", "userdel cilock-node")
	lineWith(t, s, "account cilock-noagent", "userdel cilock-noagent")
	lineWith(t, s, "account agent1", "userdel agent1")
	require.Contains(t, lineWith(t, s, "/srv/agent1", "rm -rf /srv/agent1"), "content")
	lineWith(t, s, agent1DropIn, "rm -rf "+agent1DropIn)
	require.Contains(t, s, "--purge")
	require.Contains(t, s, "/settings/directory?tab=organization#nodes", "the platform registration is not mentioned")
	require.NotContains(t, s, "drop-ins and", "the report claims drop-ins were removed")
}

// Purge removes the node's state directories and nothing that might be a person's: no account,
// no workspace, no drop-in.
func TestUninstallPurgeRemovesOnlyTheNodesStateDirectories(t *testing.T) {
	f := setupHost(t)
	f.mkfile(t, nodeunit.LaunchDir+"/agent1/x", "x")
	f.mkfile(t, nodeConfigDir+"/egress/a.allow", "x")
	var out bytes.Buffer
	require.NoError(t, Uninstall(f.Host, &out, true))

	for _, p := range []string{NodeStateDir, NodeRuntimeDir, nodeunit.LaunchDir, nodeConfigDir} {
		require.False(t, f.exists(p), "%s left by --purge", p)
	}
	for _, p := range []string{"/srv/agent1/build.log", agent1DropIn} {
		require.True(t, f.exists(p), "%s removed by --purge", p)
	}
	noAccountTouched(t, f.calls)
	s := out.String()
	require.NotContains(t, s, NodeStateDir+" ")
	lineWith(t, s, "account agent1", "userdel agent1")
	lineWith(t, s, agent1DropIn, "rm -rf "+agent1DropIn)
	require.Contains(t, s, "/settings/directory?tab=organization#nodes", "purge must say the registration remains")

	f.calls, out = nil, bytes.Buffer{} // a rerun still lists every agent: the drop-ins stayed
	require.NoError(t, Uninstall(f.Host, &out, true))
	lineWith(t, out.String(), "account agent1", "userdel agent1")
}

// An account that cannot be looked up is listed, never taken as absent.
func TestUninstallListsAnAccountItCannotLookUp(t *testing.T) {
	f := setupHost(t)
	lookup := f.LookupUser
	f.LookupUser = func(name string) (*user.User, error) {
		if name == "agent1" {
			return nil, errors.New("nss down")
		}
		return lookup(name)
	}
	var out bytes.Buffer
	require.NoError(t, Uninstall(f.Host, &out, true))
	require.Contains(t, lineWith(t, out.String(), "account agent1", "userdel agent1"), "nss down")
}

// An empty workspace is listed with rmdir; nothing is listed that is not there.
func TestUninstallListsOnlyWhatExists(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	f.agent(t, "agent2", "/srv/agent2")
	var out bytes.Buffer
	require.NoError(t, Uninstall(f.Host, &out, false))
	s := out.String()
	lineWith(t, s, "/srv/agent2", "rmdir /srv/agent2")
	for _, absent := range []string{NodeStateDir, NodeRuntimeDir, "account cilock-node", "account agent2"} {
		require.NotContains(t, s, absent+" ")
	}
}
