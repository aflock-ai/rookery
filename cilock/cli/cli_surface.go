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

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// The CLI surface is the command tree as data: what formal/cilock-cli checks
// its rules against (docs/design/planned/cilock-cli-coherence.md §5.2). The
// field names are the Lean model's (formal/cilock-cli/CilockCli/Tree.lean), so
// the model parses this file without a translation table.
//
// It is derived from the same registry the cilockd MCP tools are
// (daemonMCPRegistry, over newRoot(true)), so there is one tree walk and the
// daemon group is always in it.

type surfaceFlag struct {
	Name            string `json:"name"`
	Short           string `json:"short"`
	Kind            string `json:"kind"` // bool, scalar or repeatable
	Hidden          bool   `json:"hidden"`
	Deprecated      bool   `json:"deprecated"`
	ShortDeprecated bool   `json:"shortDeprecated"`
	// Persistent flags are accepted by every descendant too; the model
	// resolves a command's effective flags from its ancestors' (#13923).
	Persistent bool `json:"persistent"`
}

type surfaceCmd struct {
	Path        []string      `json:"path"`
	Runnable    bool          `json:"runnable"`
	HasChildren bool          `json:"hasChildren"`
	Hidden      bool          `json:"hidden"`
	Deprecated  bool          `json:"deprecated"`
	Reports     bool          `json:"reports"`
	Flags       []surfaceFlag `json:"flags"`
}

// surfaceFacts are the rule inputs the cobra tree does not carry.
// rootHasVersion and noColorHonoured are read from the live root and logger;
// the rest are asserted from the code cited beside each, and each fix PR
// replaces its assertion with a check.
type surfaceFacts struct {
	RootHasVersion   bool      `json:"rootHasVersion"`
	UsageExit        int       `json:"usageExit"`
	ExitTable        []exitRow `json:"exitTable"`
	EnvReads         []string  `json:"envReads"`
	EnvListed        []string  `json:"envListed"`
	NoColorHonoured  bool      `json:"noColorHonoured"`
	PromptOnStdout   bool      `json:"promptOnStdout"`
	PromptWithoutTty bool      `json:"promptWithoutTty"`
}

type exitRow struct {
	Code    int    `json:"code"`
	Meaning string `json:"meaning"`
}

// assertedFacts is what the code does today, read by hand.
var assertedFacts = surfaceFacts{
	PromptWithoutTty: false, // cli/trust.go: the prompt runs only when isInteractive()
}

// reportsWithoutFlag are commands whose job is a result but which have no
// format flag to say so (design §4, CLI-4).
// helpFlagName and formatFlagName are the pflag names the surface treats specially.
const (
	helpFlagName   = "help"
	formatFlagName = "format"
)

var reportsWithoutFlag = map[string]bool{"verify-bundle": true, "agent list": true}

func surfaceKind(f *pflag.Flag) string {
	t := f.Value.Type()
	switch {
	case t == pflagBoolType:
		return "bool"
	case strings.HasSuffix(t, "Slice") || strings.HasSuffix(t, "Array"):
		return "repeatable"
	default:
		return "scalar"
	}
}

// surfaceFlags is c's own flags, persistent ones included, sorted by name.
// Cobra's help flag is left out: it exists only once a command has executed.
func surfaceFlags(c *cobra.Command) []surfaceFlag {
	out := []surfaceFlag{}
	add := func(persistent bool) func(*pflag.Flag) {
		return func(f *pflag.Flag) {
			if f.Name == helpFlagName {
				return
			}
			out = append(out, surfaceFlag{Name: f.Name, Short: f.Shorthand, Kind: surfaceKind(f),
				Hidden: f.Hidden, Deprecated: f.Deprecated != "", ShortDeprecated: f.ShorthandDeprecated != "",
				Persistent: persistent})
		}
	}
	c.LocalNonPersistentFlags().VisitAll(add(false))
	c.PersistentFlags().VisitAll(add(true))
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func surfaceCommand(c *cobra.Command, path []string) surfaceCmd {
	reports := reportsWithoutFlag[strings.Join(path, " ")]
	for _, n := range []string{jsonFlag, formatFlagName, "output-format"} {
		if f := c.Flags().Lookup(n); f != nil && !f.Hidden {
			reports = true
		}
	}
	return surfaceCmd{Path: path, Runnable: c.Runnable(), HasChildren: c.HasSubCommands(),
		Hidden: c.Hidden, Deprecated: c.Deprecated != "", Reports: reports, Flags: surfaceFlags(c)}
}

// noColorHonoured reads CLI-9 off the code rather than asserting it: a
// non-empty NO_COLOR, and only that, disables the logger's colour, and the
// root carries the --no-color switch.
func noColorHonoured(root *cobra.Command) bool {
	return newLoggerWith("1").format.DisableColors && !newLoggerWith("").format.DisableColors &&
		root.PersistentFlags().Lookup(noColorFlag) != nil
}

// measuredUsageExit is CLI-6's usage code as the binary produces it: a
// fresh tree given an unknown flag, its error mapped by the same exitCodeFor
// Execute exits with.
func measuredUsageExit() int {
	r := daemonToolTree()
	r.SetArgs([]string{"--cli-surface-no-such-flag"})
	r.SetOut(io.Discard)
	r.SetErr(io.Discard)
	return exitCodeFor(r.Execute())
}

// promptReachesStdout is CLI-5 as the code behaves: the one prompt, `cilock
// trust`'s question, plan and confirmation (cli/trust.go askTrust), run
// against separate streams, reporting whether any of it reached stdout.
func promptReachesStdout() bool {
	var stdout bytes.Buffer
	c := &cobra.Command{}
	c.SetOut(&stdout)
	c.SetErr(io.Discard)
	c.SetIn(strings.NewReader("n\n"))
	_ = askTrust(c, "https://platform.example.test", &options.ResolvedTrust{})
	return stdout.Len() > 0
}

// cliSurface renders the surface: one command per line, sorted by path, so a
// change to one command is a one-line diff.
func cliSurface() ([]byte, error) {
	reg, err := daemonMCPRegistry()
	if err != nil {
		return nil, err
	}
	root := daemonToolTree()
	cmds := map[string]surfaceCmd{"": surfaceCommand(root, []string{})}
	for _, t := range reg.Tools() {
		c, _, err := root.Find(strings.Fields(t.Path))
		if err != nil {
			return nil, err
		}
		for p := c; p != nil && p != root; p = p.Parent() {
			words := strings.Fields(strings.TrimPrefix(p.CommandPath(), root.Name()))
			cmds[strings.Join(words, " ")] = surfaceCommand(p, words)
		}
	}
	keys := make([]string, 0, len(cmds))
	for k := range cmds {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	facts := assertedFacts
	facts.RootHasVersion = root.Version != "" && root.Flags().Lookup(versionFlag) != nil
	facts.NoColorHonoured = noColorHonoured(root)
	facts.ExitTable = exitTable
	facts.UsageExit = measuredUsageExit()
	facts.PromptOnStdout = promptReachesStdout()
	// envReads is the registry, which TestEnvRegistryCoversEverySource holds
	// to the source; envListed is what `cilock help environment` prints.
	facts.EnvReads = make([]string, 0, len(envRegistry))
	for _, v := range envRegistry {
		facts.EnvReads = append(facts.EnvReads, v.Name)
	}
	facts.EnvListed = listedEnv()
	fb, err := json.Marshal(facts)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("{\"facts\":")
	b.Write(fb)
	b.WriteString(",\n\"commands\":[\n")
	for i, k := range keys {
		cb, err := json.Marshal(cmds[k])
		if err != nil {
			return nil, err
		}
		b.Write(cb)
		if i < len(keys)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("]}\n")
	return b.Bytes(), nil
}
