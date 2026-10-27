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
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

// `node serve` and `node shim` exist only behind CILOCK_EXPERIMENTAL_NODE=1;
// with the gate off the path resolves to the `node` group, not to them.
func TestNodeServeAndShimAreGated(t *testing.T) {
	for _, gate := range []string{"", "0", "1"} {
		t.Setenv("CILOCK_EXPERIMENTAL_NODE", gate)
		for _, sub := range []string{"serve", "shim"} {
			c, _, err := New().Find([]string{"node", sub})
			found := err == nil && c.Name() == sub
			require.Equal(t, gate == "1", found, "gate %q, node %s", gate, sub)
		}
	}
}

// The launch socket's cap is the node's to set: 256 by default, and a value
// under 1 is a usage error refused before anything is opened.
func TestNodeServeLaunchCapFlag(t *testing.T) {
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "1")
	f := nodeServeCmd().Flags().Lookup("max-launch-conns")
	require.NotNil(t, f)
	require.Equal(t, "256", f.DefValue)
	for _, v := range []string{"0", "-1", "x"} {
		root := New()
		root.SetArgs([]string{"node", "serve", "--max-launch-conns", v})
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		err := root.Execute()
		require.ErrorContains(t, err, "max-launch-conns", v)
		require.Equal(t, exitUsage, exitCodeFor(err), v)
	}
}
