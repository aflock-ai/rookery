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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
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

	err = executeCmd("verify", "--zzzzzzzzzz")
	require.Error(t, err)
	first, rest, _ := strings.Cut(err.Error(), "\n")
	require.Equal(t, "unknown flag: --zzzzzzzzzz", first, "pflag's own message stays the first line")
	require.Equal(t, exitUsage, exitCodeFor(err))
	requireNewerCilockHint(t, rest, "--zzzzzzzzzz")
}

// TestUnknownFlagSaysANewerCilockMayHaveIt (#14619): a 4.2.0 cilock given the
// /try challenge's --attestor-secretscan-scope said only "unknown flag", and
// the operator could not tell a typo from a binary that predates the flag.
// The error now ends with one line naming this cilock's version and the
// installer, after pflag's text and any suggestion, so a parser of the first
// line sees what it always did.
func TestUnknownFlagSaysANewerCilockMayHaveIt(t *testing.T) {
	err := executeCmd("run", "--attestor-nosuch-scope=tree", "--", "true")
	require.Error(t, err)
	first, rest, _ := strings.Cut(err.Error(), "\n")
	require.Equal(t, "unknown flag: --attestor-nosuch-scope", first)
	requireNewerCilockHint(t, rest, "--attestor-nosuch-scope")

	err = executeCmd("verify", "--polcy", "p.json")
	require.Error(t, err)
	msg := err.Error()
	require.True(t, strings.HasPrefix(msg, "unknown flag: --polcy\n\nDid you mean this?\n\t--policy\n\n"), msg)
	_, last, _ := strings.Cut(msg, "\t--policy\n\n")
	requireNewerCilockHint(t, last, "--polcy")
}

// requireNewerCilockHint: rest is exactly the one hint line for name.
func requireNewerCilockHint(t *testing.T, rest, name string) {
	t.Helper()
	require.NotContains(t, rest, "\n", "the hint is one line")
	require.Contains(t, rest, name)
	require.Contains(t, rest, "newer than this cilock ("+Version+")", "the hint names this binary's version")
	require.Contains(t, rest, cilockInstallCommand())
	require.Contains(t, rest, "/api/tools", "an air-gapped host is told where its cilock comes from")
}

// TestNewerCilockHintInstallSource is #24940 item 2: the hint sent every host
// to cilock.dev, and an appliance's cilock comes from /api/tools. The hint
// honors CILOCK_DIST_BASE as the update check does, and names /api/tools.
func TestNewerCilockHintInstallSource(t *testing.T) {
	for _, tc := range []struct {
		name, base, want, notWant string
	}{
		{"default", "", "curl -fsSL https://cilock.dev/install.sh | sh", ""},
		// Review round 1: a private mirror's URL can carry credentials, and
		// the hint lands in CI logs, so the mirror is named by its variable.
		{"mirror", "https://user:s3cret@mirror.example/cilock/", `curl -fsSL "${CILOCK_DIST_BASE%/}/install.sh" | sh`, "s3cret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CILOCK_DIST_BASE", tc.base)
			hint := newerCilockHint("--no-browser")
			assert.Contains(t, hint, tc.want)
			assert.Contains(t, hint, "on an air-gapped host, download it from your platform's /api/tools")
			if tc.notWant != "" {
				assert.NotContains(t, hint, tc.notWant)
			}
		})
	}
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
