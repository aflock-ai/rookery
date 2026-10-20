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

// jade:ring local

package cli

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestUnknownFlagSuggests: an unknown long flag keeps pflag's own first line,
// names the nearest flag the command accepts, and exits 64 (design CLI-11,
// AG-3). A deprecated or hidden spelling is never offered.
func TestUnknownFlagSuggests(t *testing.T) {
	err := executeCmd("verify", "--polcy", "p.json")
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown flag: --polcy\n\nDid you mean this?\n\t--policy")
	require.Equal(t, exitUsage, exitCodeFor(err))

	err = executeCmd("verify", "--polcy=p.json")
	require.Error(t, err)
	require.Contains(t, err.Error(), "\t--policy", "the --flag=value form suggests too")

	err = executeCmd("run", "--archivist-serve", "x", "--", "true")
	require.Error(t, err)
	require.Contains(t, err.Error(), "\t--archivista-server")
	require.NotContains(t, err.Error(), "--archivist-server\n", "a deprecated alias is not suggested")
	require.NotContains(t, err.Error(), "\t--archivist-server")

	err = executeCmd("verify", "--zzzzzzzzzz")
	require.Error(t, err)
	require.Equal(t, "unknown flag: --zzzzzzzzzz", err.Error(), "nothing near: pflag's message alone")
	require.Equal(t, exitUsage, exitCodeFor(err))
}

// TestUnknownSubcommandUnderAGroup: `cilock policy valdate` used to print the
// group's help and exit 0. It is now cobra's unknown-command error for that
// group, with its suggestion, and exits 64. A group alone still shows help,
// and a real subcommand still runs.
func TestUnknownSubcommandUnderAGroup(t *testing.T) {
	err := unknownSubcommand(New(), []string{"policy", "valdate"})
	require.Error(t, err)
	require.Contains(t, err.Error(), `unknown command "valdate" for "cilock policy"`)
	require.Contains(t, err.Error(), "Did you mean this?\n\tvalidate")
	require.Equal(t, exitUsage, exitCodeFor(err))

	err = unknownSubcommand(New(), []string{"--log-level", "debug", "policy", "--log-level=info", "nosuch"})
	require.Error(t, err, "flags before and after the group do not hide the word")
	require.Contains(t, err.Error(), `unknown command "nosuch" for "cilock policy"`)

	for _, ok := range [][]string{
		{"policy"},                      // a group alone: help, exit 0
		{"policy", "--help"},            // asked for help
		{"policy", "validate", "extra"}, // runnable: its own Args decide
		{"no-such-command"},             // the root: cobra already refuses it
		{"version"},
		{},
	} {
		require.NoError(t, unknownSubcommand(New(), ok), "%v", ok)
	}

	err = executeArgs([]string{"attestors", "lst"})
	require.Error(t, err, "Execute refuses it before the tree runs")
	require.Equal(t, exitUsage, exitCodeFor(err))
}
