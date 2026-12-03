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
	"encoding/json"
	"os"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const cliSurfaceFile = "cli_surface.json"

// TestCLISurfaceSnapshotIsCurrent holds cli_surface.json equal to the live
// tree, so the file formal/cilock-cli checks is the binary's surface and not
// a stale copy. A CLI change regenerates it with
// CILOCK_CLI_SURFACE_REGEN=1 go test ./cli -run TestCLISurfaceSnapshotIsCurrent
// and the diff is reviewed with the change.
func TestCLISurfaceSnapshotIsCurrent(t *testing.T) {
	// The surface is the default build: the experimental node group is not in it.
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "")
	got, err := cliSurface()
	require.NoError(t, err)
	if os.Getenv("CILOCK_CLI_SURFACE_REGEN") == "1" {
		require.NoError(t, os.WriteFile(cliSurfaceFile, got, 0o644)) //nolint:gosec // G306: committed source file
		return
	}
	want, err := os.ReadFile(cliSurfaceFile)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got),
		"cli_surface.json is stale; fix: jade remote generate (or CILOCK_CLI_SURFACE_REGEN=1, then rebuild formal/cilock-cli)")
}

// TestCLISurfaceShape pins what the model relies on: valid JSON, the root
// present with an empty path, every hidden and deprecated bit carried, and
// kinds drawn only from the model's three.
func TestCLISurfaceShape(t *testing.T) {
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "")
	raw, err := cliSurface()
	require.NoError(t, err)
	var doc struct {
		Facts    surfaceFacts `json:"facts"`
		Commands []surfaceCmd `json:"commands"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	byPath := map[string]surfaceCmd{}
	for _, c := range doc.Commands {
		key := ""
		for i, w := range c.Path {
			if i > 0 {
				key += " "
			}
			key += w
		}
		byPath[key] = c
		for _, f := range c.Flags {
			require.Contains(t, []string{"bool", "scalar", "repeatable"}, f.Kind, "%s --%s", key, f.Name)
			require.NotEqual(t, "help", f.Name, "cobra's help flag depends on execution and is left out")
		}
	}
	require.Contains(t, byPath, "", "the root carries the persistent flags")
	require.Contains(t, byPath, "daemon _serve", "the walk covers hidden commands")
	require.True(t, byPath["daemon"].Hidden)
	require.NotContains(t, byPath, "agent enroll", "the deprecated alias was removed; no deprecated command remains to probe")
	require.True(t, byPath["verify-bundle"].Reports)
	flag := func(cmd, name string) surfaceFlag {
		for _, f := range byPath[cmd].Flags {
			if f.Name == name {
				return f
			}
		}
		t.Fatalf("%s has no --%s", cmd, name)
		return surfaceFlag{}
	}
	require.True(t, flag("verify", "format").ShortDeprecated, "verify -o is a deprecated alias (#9311)")
	require.True(t, flag("run", "signer-fulcio-token").Hidden)
	require.True(t, flag("", "log-level").Persistent, "root persistent flags reach every command")
	require.False(t, flag("run", "outfile").Persistent)
	require.Equal(t, "repeatable", flag("run", "subjects").Kind)
	require.Equal(t, doc.Facts.RootHasVersion, New().Version != "")
}

// TestCLISurfaceSeesAChange is the negative control: a flag added to a live
// command after the registry is built changes the rendering.
func TestCLISurfaceSeesAChange(t *testing.T) {
	c := &cobra.Command{Use: "x", Run: func(*cobra.Command, []string) {}}
	before := surfaceCommand(c, []string{"x"})
	c.Flags().StringP("outfile", "o", "", "")
	after := surfaceCommand(c, []string{"x"})
	require.NotEqual(t, before, after)
	require.Equal(t, []surfaceFlag{{Name: "outfile", Short: "o", Kind: "scalar"}}, after.Flags)
	c.PersistentFlags().Bool("json", false, "")
	require.Contains(t, surfaceCommand(c, []string{"x"}).Flags,
		surfaceFlag{Name: "json", Kind: "bool", Persistent: true}, "a persistent flag is marked so")
}
