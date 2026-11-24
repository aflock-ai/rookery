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
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/stretchr/testify/require"
)

// cilock node uninstall runs the teardown again (#15222), with and without --purge. The host
// here is not root, so nodeinstall.Uninstall refuses before it reads or changes anything.
func TestNodeUninstallRunsTheTeardown(t *testing.T) {
	saved := uninstallHost
	t.Cleanup(func() { uninstallHost = saved })
	var asked int
	uninstallHost = func() (nodeinstall.Host, error) {
		asked++
		return nodeinstall.Host{Root: t.TempDir(), Euid: 1000}, nil
	}
	for _, args := range [][]string{{}, {"--purge"}} {
		cmd := nodeUninstallCmd()
		cmd.SetArgs(args)
		cmd.SilenceUsage = true
		require.EqualError(t, cmd.Execute(), "cilock node uninstall must run as root", "%v", args)
	}
	require.Equal(t, 2, asked)
	require.NotContains(t, nodeUninstallCmd().Short, "Disabled")
}
