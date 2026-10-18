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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// parityProblems is the MCP parity gate. It walks the command tree on its
// own, never through the registry's walk, and names every runnable command
// without a tool, every non-hidden flag a tool's schema lacks or types
// differently, every command without a reviewed class, and every table entry
// that names no command.
func parityProblems(root *cobra.Command, reg *mcptools.Registry, table map[string]mcptools.Entry) []string {
	var problems []string
	commands := map[string]bool{}
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		if len(path) > 0 && c.Runnable() {
			p := strings.Join(path, " ")
			commands[p] = true
			problems = append(problems, commandProblems(root, c, p, reg, table)...)
		}
		for _, sub := range c.Commands() {
			walk(sub, append(append([]string{}, path...), sub.Name()))
		}
	}
	walk(root, nil)
	if n := len(reg.Tools()); n != len(commands) {
		problems = append(problems, fmt.Sprintf("%d tools for %d runnable commands", n, len(commands)))
	}
	for p := range table {
		if !commands[p] {
			problems = append(problems, fmt.Sprintf("daemon_mcp_class.json names %q, which is not a command", p))
		}
	}
	sort.Strings(problems)
	return problems
}

// commandProblems checks one runnable command c at path p: its tool, every
// non-hidden flag in the tool's schema with the CLI's type, its reviewed
// class, and its argument review.
func commandProblems(root, c *cobra.Command, p string, reg *mcptools.Registry, table map[string]mcptools.Entry) []string {
	var problems []string
	tool, ok := reg.Tool(strings.ReplaceAll(p, " ", "_"))
	if !ok || tool.Path != p {
		problems = append(problems, fmt.Sprintf("command %q has no MCP tool", p))
		tool = nil
	}
	if tool != nil {
		problems = append(problems, schemaProblems(root, c, tool)...)
	}
	e, ok := table[p]
	if !ok || e.Reason == "" || (e.Class != mcptools.Live && e.Class != mcptools.Deferred) {
		problems = append(problems, fmt.Sprintf("command %q has no reviewed class in daemon_mcp_class.json", p))
	}
	if ok && tool != nil {
		problems = append(problems, argumentReviewProblems(p, tool, e)...)
	}
	return problems
}

// schemaProblems names every non-hidden flag c accepts (its own and its
// non-root ancestors' persistent flags, the nearest definition of a name
// winning as it does in cobra) that tool's schema lacks or types differently
// from the CLI, and every schema property that is no such flag.
func schemaProblems(root, c *cobra.Command, tool *mcptools.Tool) []string {
	var problems []string
	props, _ := tool.InputSchema["properties"].(map[string]any)
	seen := map[string]bool{}
	visible := map[string]bool{mcptools.ArgsProperty: true}
	check := func(f *pflag.Flag) {
		if seen[f.Name] {
			return
		}
		seen[f.Name] = true
		if f.Hidden {
			return
		}
		visible[f.Name] = true
		s, ok := props[f.Name].(map[string]any)
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("tool %s: schema lacks flag --%s", tool.Name, f.Name))
		case s["type"] != mcptools.JSONType(f.Value.Type()):
			problems = append(problems, fmt.Sprintf("tool %s: --%s is %v in the schema, %s on the CLI", tool.Name, f.Name, s["type"], f.Value.Type()))
		}
	}
	c.LocalNonPersistentFlags().VisitAll(check)
	for a := c; a != root; a = a.Parent() {
		a.PersistentFlags().VisitAll(check)
	}
	for name := range props {
		if !visible[name] {
			problems = append(problems, fmt.Sprintf("tool %s: schema carries --%s, which the command does not accept visibly", tool.Name, name))
		}
	}
	return problems
}

// argumentReviewProblems holds a live entry to every argument of its tool:
// each one allowed or refused, never both, and no name the tool lacks. A
// deferred entry reviews no arguments, because none is ever passed.
func argumentReviewProblems(path string, tool *mcptools.Tool, e mcptools.Entry) []string {
	props, _ := tool.InputSchema["properties"].(map[string]any)
	var problems []string
	allowed := map[string]bool{}
	for _, a := range e.Allow {
		allowed[a] = true
	}
	if e.Class != mcptools.Live {
		if len(e.Allow)+len(e.Refuse) > 0 {
			problems = append(problems, fmt.Sprintf("deferred %q reviews arguments it never passes", path))
		}
		return problems
	}
	for name := range props {
		_, refused := e.Refuse[name]
		switch {
		case allowed[name] && refused:
			problems = append(problems, fmt.Sprintf("live %q both allows and refuses %q", path, name))
		case !allowed[name] && !refused:
			problems = append(problems, fmt.Sprintf("live %q: argument %q is neither allowed nor refused", path, name))
		}
	}
	for name := range allowed {
		if _, ok := props[name]; !ok {
			problems = append(problems, fmt.Sprintf("live %q allows %q, which it does not have", path, name))
		}
	}
	for name := range e.Refuse {
		if _, ok := props[name]; !ok {
			problems = append(problems, fmt.Sprintf("live %q refuses %q, which it does not have", path, name))
		}
	}
	return problems
}

func classes(t *testing.T) map[string]mcptools.Entry {
	t.Helper()
	table, err := mcpToolClasses()
	if err != nil {
		t.Fatal(err)
	}
	return table
}

func TestMCPParity_EveryCommandAndFlagHasAClassifiedTool(t *testing.T) {
	reg, err := daemonMCPRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if problems := parityProblems(daemonToolTree(), reg, classes(t)); len(problems) > 0 {
		t.Fatalf("cilockd MCP parity: %d problems; classify new commands in cli/daemon_mcp_class.json:\n  %s",
			len(problems), strings.Join(problems, "\n  "))
	}
}

// The default CLI tree (no experimental env) must be a subset of the tool
// tree, so no command reachable by a user lacks a tool.
func TestMCPParity_DefaultTreeIsCovered(t *testing.T) {
	t.Setenv(experimentalDaemonEnv, "")
	reg, err := daemonMCPRegistry()
	if err != nil {
		t.Fatal(err)
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.HasParent() && c.Runnable() {
			p := strings.TrimPrefix(c.CommandPath(), binaryName+" ")
			if _, ok := reg.Tool(mcptools.ToolName(p)); !ok {
				t.Errorf("%q is a CLI command with no tool", p)
			}
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(New())
}

// The gate must go red on the two drifts it exists for: a new command nobody
// classified, and a new flag the schema does not carry.
func TestMCPParity_GoesRedOnANewCommandOrFlag(t *testing.T) {
	root := daemonToolTree()
	root.AddCommand(&cobra.Command{Use: "brand-new", RunE: func(*cobra.Command, []string) error { return nil }})
	reg, err := mcptools.Build(root, classes(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(parityProblems(root, reg, classes(t)), "\n"); !strings.Contains(got, `command "brand-new" has no reviewed class`) {
		t.Errorf("an unclassified command passed the gate:\n%s", got)
	}
	if tool, _ := reg.Tool("brand-new"); tool == nil || tool.Class != mcptools.Deferred {
		t.Errorf("an unclassified command is not deferred: %+v", tool)
	}

	root = daemonToolTree()
	reg, err = mcptools.Build(root, classes(t))
	if err != nil {
		t.Fatal(err)
	}
	verify, _, _ := root.Find([]string{"verify"})
	verify.Flags().String("added-after-build", "", "")
	if got := strings.Join(parityProblems(root, reg, classes(t)), "\n"); !strings.Contains(got, "schema lacks flag --added-after-build") {
		t.Errorf("a flag missing from the schema passed the gate:\n%s", got)
	}

	// A flag added to a live command, schema and all, still needs a review.
	reg, err = mcptools.Build(root, classes(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(parityProblems(root, reg, classes(t)), "\n"); !strings.Contains(got, `argument "added-after-build" is neither allowed nor refused`) {
		t.Errorf("an unreviewed flag on a live command passed the gate:\n%s", got)
	}
}

func TestMCPParity_ReportListsEveryTool(t *testing.T) {
	reg, err := daemonMCPRegistry()
	if err != nil {
		t.Fatal(err)
	}
	cmd := daemonMCPParityCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Tools []mcpParityRow `json:"tools"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Tools) != len(reg.Tools()) {
		t.Fatalf("report has %d rows, registry %d tools", len(report.Tools), len(reg.Tools()))
	}
	for _, r := range report.Tools {
		if r.Reason == "" || (r.Class != mcptools.Live && r.Class != mcptools.Deferred) || !strings.HasPrefix(r.Command, "cilock ") {
			t.Errorf("bad row %+v", r)
		}
	}
}

func callAs(t *testing.T, uid, tool, args string) mcptools.Outcome {
	t.Helper()
	d, err := daemonMCPDispatcher()
	if err != nil {
		t.Fatal(err)
	}
	c := mcptools.Caller{OS: "linux", UID: uid, Username: "user" + uid, VerifiedBy: mcptools.VerifiedBySockDiag, Cookie: "77"}
	return d.Call(mcptools.WithCaller(context.Background(), c), tool, json.RawMessage(args))
}

func TestMCPCaller_DeferredToolsRefuseWithTheCustodyCode(t *testing.T) {
	for _, tool := range []string{"run", "attest", "sign", "login", "agent_status", "keyid_show"} {
		out := callAs(t, "1001", tool, `{}`)
		if out.Refusal == nil || out.Refusal.Code != mcptools.CodeToolDeferred {
			t.Errorf("%s: %+v", tool, out)
		}
	}
	if out := callAs(t, "1001", "verify", `{"signer-file-key-path":"/k"}`); out.Refusal == nil || out.Refusal.Code != mcptools.CodeToolDeferred {
		t.Errorf("verify with a signer: %+v", out)
	}
}

func TestMCPCaller_LiveToolRunsTheCLIFunction(t *testing.T) {
	out := callAs(t, "1001", "version", `{"json":true}`)
	if out.Refusal != nil || out.Err != "" || out.Structured["version"] != Version {
		t.Fatalf("%+v", out)
	}
	// version's text form prints with fmt.Printf straight to os.Stdout.
	if out := callAs(t, "1001", "version", `{}`); !strings.HasPrefix(out.Stdout, "cilock "+Version) {
		t.Errorf("a direct os.Stdout print was not captured: %q", out.Stdout)
	}
}
