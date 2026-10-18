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

//go:build linux

// jade:ring local

package nodeinstall

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

// agentFake is newFake plus a recorded owner per path and agent1's groups.
func agentFake(t *testing.T, uid string, groups []string) (*fakeHost, map[string]int) {
	t.Helper()
	f := newFake(t)
	owners := map[string]int{}
	f.LookupUser = func(name string) (*user.User, error) {
		if name != "agent1" {
			return nil, user.UnknownUserError(name)
		}
		return &user.User{Uid: uid, Gid: uid, Username: "agent1"}, nil
	}
	f.UserGroups = func(*user.User) ([]string, error) { return groups, nil }
	f.OwnerOf = func(p string) (int, error) {
		if o, ok := owners[p]; ok {
			return o, nil
		}
		return -1, errors.New("no owner recorded")
	}
	return f, owners
}

func mkWorkspace(t *testing.T, f *fakeHost, owners map[string]int, ws string, owner int, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(f.Root, ws)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.Chmod(dir, mode))
	owners[dir] = owner
	return dir
}

func TestEnableAgentWritesTheRenderedDropIn(t *testing.T) {
	f, owners := agentFake(t, "1500", []string{"agent1"})
	spec := nodeunit.AgentSpec{User: "agent1", Workspace: "/srv/agents/agent1"}
	mkWorkspace(t, f, owners, spec.Workspace, 1500, 0o750)
	require.NoError(t, EnableAgent(f.Host, spec))
	path, _ := nodeunit.DropInPath("agent1")
	got, mode := f.read(t, path)
	want, _ := nodeunit.RenderDropIn(spec)
	require.Equal(t, want, got)
	require.Equal(t, os.FileMode(0o644), mode)
	tmpfiles, _ := f.read(t, "/etc/tmpfiles.d/cilock-agent-agent1.conf")
	require.Equal(t, "d /run/cilock-launch/agent1 0750 cilock-node 1500 -\n", tmpfiles)
	require.Equal(t, "systemctl daemon-reload", f.calls[len(f.calls)-1])
}

// D4: the ALPS 2 credit needs a dedicated, unprivileged agent account. Every
// way the account or its workspace could hand the agent reach outside the
// unit is refused before a drop-in is written.
func TestEnableAgentRefusesAnAccountOrWorkspaceThatLeaks(t *testing.T) {
	spec := nodeunit.AgentSpec{User: "agent1", Workspace: "/srv/agents/agent1"}
	for name, tc := range map[string]struct {
		uid    string
		groups []string
		mode   os.FileMode
		owner  int
		link   bool
		euid   int
	}{
		"system uid":      {uid: "999", mode: 0o750, owner: 999},
		"root uid":        {uid: "0", mode: 0o750, owner: 0},
		"non-numeric uid": {uid: "x", mode: 0o750, owner: 1500},
		"docker group":    {uid: "1500", groups: []string{"agent1", "docker"}, mode: 0o750, owner: 1500},
		"sudo group":      {uid: "1500", groups: []string{"sudo"}, mode: 0o750, owner: 1500},
		"tss group":       {uid: "1500", groups: []string{"tss"}, mode: 0o750, owner: 1500},
		"node group":      {uid: "1500", groups: []string{nodeunit.NodeUser}, mode: 0o750, owner: 1500},
		"group writable":  {uid: "1500", mode: 0o770, owner: 1500},
		"world writable":  {uid: "1500", mode: 0o757, owner: 1500},
		"other owner":     {uid: "1500", mode: 0o750, owner: 1501},
		"symlink":         {uid: "1500", mode: 0o750, owner: 1500, link: true},
		"not root caller": {uid: "1500", mode: 0o750, owner: 1500, euid: 1000},
	} {
		f, owners := agentFake(t, tc.uid, tc.groups)
		f.Euid = tc.euid
		if tc.link {
			real := mkWorkspace(t, f, owners, "/srv/real", tc.owner, tc.mode)
			require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "srv/agents"), 0o755))
			require.NoError(t, os.Symlink(real, filepath.Join(f.Root, spec.Workspace)))
		} else {
			mkWorkspace(t, f, owners, spec.Workspace, tc.owner, tc.mode)
		}
		require.Error(t, EnableAgent(f.Host, spec), name)
		path, _ := nodeunit.DropInPath("agent1")
		_, err := os.Stat(filepath.Join(f.Root, path))
		require.True(t, os.IsNotExist(err), name)
	}
	f, _ := agentFake(t, "1500", nil)
	require.ErrorContains(t, EnableAgent(f.Host, nodeunit.AgentSpec{User: "ghost", Workspace: "/srv/a"}), "ghost")
	require.Error(t, EnableAgent(f.Host, nodeunit.AgentSpec{User: "agent1", Workspace: "/srv/missing"}))
}
