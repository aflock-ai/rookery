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

//go:build unix

// jade:ring local

package launchdbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func agentExe(t *testing.T) (dir, exe string) {
	t.Helper()
	dir = boxDir(t)
	exe = filepath.Join(dir, "agent")
	require.NoError(t, os.WriteFile(exe, []byte("\xcf\xfa\xed\xfe"), 0o755))
	return dir, exe
}

// The darwin shim measures the agent and then execs it by path, because a
// Mac has no fexecve. That binding holds only if the agent uid cannot swap
// the file in between: the file and every directory to it are root's or the
// node's, writable by their owner alone, with no ACL entry that lets anyone
// else change them, and the file is no symlink.
func TestTrustedExecutableRefusesAnythingTheAgentCouldSwap(t *testing.T) {
	dir, exe := agentExe(t)
	node := os.Geteuid() + 7
	require.NoError(t, TrustedExecutable(exe, node), "the control: a root-only chain")

	for name, mode := range map[string]os.FileMode{"group-writable file": 0o775, "other-writable file": 0o757} {
		require.NoError(t, os.Chmod(exe, mode))
		require.Error(t, TrustedExecutable(exe, node), name)
	}
	require.NoError(t, os.Chmod(exe, 0o755))
	require.NoError(t, os.Chmod(dir, 0o777))
	require.Error(t, TrustedExecutable(exe, node), "other-writable directory")
	require.NoError(t, os.Chmod(dir, 0o755))

	// Owned by an account that is neither root nor the node: the agent.
	me := rootUID
	rootUID = me + 1
	require.Error(t, TrustedExecutable(exe, node), "chain owned by the agent")
	require.NoError(t, TrustedExecutable(exe, me), "the same chain, owned by the node")
	rootUID = me

	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(exe, link))
	require.Error(t, TrustedExecutable(link, node), "a symlink as the executable")
	require.Error(t, TrustedExecutable(dir, node), "a directory")
	require.Error(t, TrustedExecutable(filepath.Join(dir, "missing"), node), "nothing there")
	require.Error(t, TrustedExecutable("agent", node), "a relative path")
	require.Error(t, TrustedExecutable(dir+"/../box/agent", node), "an unclean path")
}

func TestTrustedExecutableRefusesAnACLThatLetsAnotherAccountWrite(t *testing.T) {
	_, exe := agentExe(t)
	for _, acl := range []string{
		" 0: user:agent1 allow write",
		" 0: group:everyone allow append",
		" 0: user:agent1 allow read,delete",
		" 0: user:agent1 allow writesecurity",
		" 0: user:agent1 allow add_file", // on a directory of the chain
	} {
		dirACL = func(string) (string, error) { return acl, nil }
		require.Error(t, TrustedExecutable(exe), acl)
	}
	for _, acl := range []string{"", " 0: user:agent1 allow read,execute", " 0: user:agent1 deny write"} {
		dirACL = func(string) (string, error) { return acl, nil }
		require.NoError(t, TrustedExecutable(exe), acl)
	}
}
