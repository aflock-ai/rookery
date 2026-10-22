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

//go:build linux

package cli

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// `node enable-agent` exists only behind the gate, needs both flags, and
// writes nothing unless it is root (nodeinstall.EnableAgent decides).
func TestNodeEnableAgent(t *testing.T) {
	for _, gate := range []string{"", "1"} {
		t.Setenv("CILOCK_EXPERIMENTAL_NODE", gate)
		c, _, err := New().Find([]string{"node", "enable-agent"})
		require.Equal(t, gate == "1", err == nil && c.Name() == "enable-agent", "gate %q", gate)
	}

	run := func(args ...string) error {
		root := New()
		root.SetArgs(append([]string{"node", "enable-agent"}, args...))
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		return root.Execute()
	}
	require.ErrorContains(t, run("--user", "agent1"), "workspace")
	require.ErrorContains(t, run("--workspace", "/srv/agent1"), "user")
	if os.Geteuid() != 0 {
		require.ErrorContains(t, run("--user", "agent1", "--workspace", "/srv/agent1"), "must run as root")
	}
}
