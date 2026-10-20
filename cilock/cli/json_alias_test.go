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

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// TestEveryFormatCommandTakesJSON: in both trees, every command that reports
// through --format also takes a visible --json (design CLI-4).
func TestEveryFormatCommandTakesJSON(t *testing.T) {
	for name, root := range map[string]*cobra.Command{"cli": New(), "daemon tools": daemonToolTree()} {
		var walk func(c *cobra.Command)
		n := 0
		walk = func(c *cobra.Command) {
			if f := c.LocalNonPersistentFlags().Lookup(formatFlagName); f != nil && !f.Hidden {
				j := c.Flags().Lookup(jsonFlag)
				require.NotNil(t, j, "%s: %s has --format and no --json", name, c.CommandPath())
				require.False(t, j.Hidden, c.CommandPath())
				require.Equal(t, "bool", j.Value.Type(), c.CommandPath())
				n++
			}
			for _, s := range c.Commands() {
				walk(s)
			}
		}
		walk(root)
		require.GreaterOrEqual(t, n, 12, "%s: the walk reached the format commands", name)
	}
}

// TestJSONMeansFormatJSON pins the alias: --json selects --format json, agrees
// with an explicit --format json in either order, refuses any other format
// in either order as a usage error, and --json=false restores the default.
func TestJSONMeansFormatJSON(t *testing.T) {
	parse := func(args ...string) (string, error) {
		var format string
		c := &cobra.Command{Use: "x", Run: func(*cobra.Command, []string) {}}
		c.Flags().StringVar(&format, formatFlagName, "text", "")
		addJSONAliases(c)
		markUsageErrors(c)
		c.SetArgs(args)
		err := c.Execute()
		return format, err
	}
	for _, ok := range [][]string{
		{"--json"}, {"--json=true"}, {"--json", "--format", "json"}, {"--format", "json", "--json"},
	} {
		got, err := parse(ok...)
		require.NoError(t, err, "%v", ok)
		require.Equal(t, "json", got, "%v", ok)
	}
	for _, bad := range [][]string{{"--json", "--format", "text"}, {"--format", "text", "--json"}} {
		_, err := parse(bad...)
		require.Error(t, err, "%v", bad)
		require.Contains(t, err.Error(), `--json and --format "text" cannot be combined`)
		require.Equal(t, exitUsage, exitCodeFor(err), "%v", bad)
	}
	// An explicit empty format is a format other than json in either order,
	// never read as an omitted one.
	for _, bad := range [][]string{{"--json", "--format="}, {"--format=", "--json"}} {
		_, err := parse(bad...)
		require.Error(t, err, "%v", bad)
		require.Contains(t, err.Error(), `--json and --format "" cannot be combined`)
		require.Equal(t, exitUsage, exitCodeFor(err), "%v", bad)
	}
	got, err := parse("--json", "--json=false")
	require.NoError(t, err)
	require.Equal(t, "text", got, "--json=false puts the default back")
	got, err = parse("--format", "yaml", "--json=false")
	require.NoError(t, err)
	require.Equal(t, "yaml", got, "--json=false leaves an explicit --format alone")
	got, err = parse()
	require.NoError(t, err)
	require.Equal(t, "text", got, "control: nothing given, the default")

	err = executeCmd("tools", "standards", "--json", "--format", "text")
	require.Error(t, err, "the real tree refuses the conflict")
	require.Equal(t, exitUsage, exitCodeFor(err))
}
