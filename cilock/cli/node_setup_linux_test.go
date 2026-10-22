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

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// `node setup` exists behind the gate, takes no positional args, and a
// non-root run with a flagged tenant refuses before writing anything.
func TestNodeSetupExistsAndRefusesWithoutRoot(t *testing.T) {
	for _, gate := range []string{"", "1"} {
		t.Setenv("CILOCK_EXPERIMENTAL_NODE", gate)
		c, _, err := New().Find([]string{"node", "setup"})
		require.Equal(t, gate == "1", err == nil && c.Name() == "setup", "gate %q", gate)
	}
	if os.Geteuid() == 0 {
		t.Skip("runs as root; the refusal is for a normal user")
	}
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "1")
	t.Setenv("SUDO_USER", "")
	root := New()
	root.SetArgs([]string{"node", "setup", "--tenant", "5f0c1d2e-0000-4000-8000-000000009a12"})
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	require.ErrorContains(t, root.Execute(), "must run as root")
}

// A rerun reads back the tenant and the one enabled agent.
func TestConfiguredNodeReadsWhatSetupLeft(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/systemd/system/cilock-agent@builder.service.d")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "10-agent.conf"),
		[]byte("[Service]\nUser=builder\nWorkingDirectory=/srv/builder\nReadWritePaths=/srv/builder\n"), 0o644))
	c := configuredNode(root)
	require.Equal(t, "builder", c.Agent)
	require.Equal(t, "/srv/builder", c.Workspace)

	other := filepath.Join(root, "etc/systemd/system/cilock-agent@second.service.d")
	require.NoError(t, os.MkdirAll(other, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(other, "10-agent.conf"), []byte("[Service]\nUser=second\n"), 0o644))
	require.Empty(t, configuredNode(root).Agent, "two enabled agents are ambiguous; neither is reused")
}
