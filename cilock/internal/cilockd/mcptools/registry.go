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

// Package mcptools derives cilockd's MCP tools from the cilock command tree:
// one tool per runnable command, its input schema from the command's flags,
// and its class (live or deferred) from one reviewed table. Nothing here names
// a command by hand except that table, so a new command has a tool the moment
// it exists, and the parity test fails until someone classifies it.
package mcptools

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// ArgsProperty carries a command's positional arguments. No flag may use the
// name; Build refuses a tree where one does.
const ArgsProperty = "args"

// JSON Schema type names and keys (draft 2020-12) the schemas use.
const (
	TypeString  = "string"
	TypeBoolean = "boolean"
	TypeInteger = "integer"
	TypeNumber  = "number"
	TypeArray   = "array"
	TypeObject  = "object"
	keyType     = "type"
	keyDesc     = "description"
)

// reservedNames are the daemon's own structural tools (cilockd.md §4.1). A
// command whose derived name collides would shadow them.
var reservedNames = map[string]bool{"status": true, "identity": true}

// Tool is one MCP tool: a runnable cilock command, its schema and its class.
type Tool struct {
	Name        string
	Path        string // command path without the root, e.g. "policy validate"
	Description string // the command's Short
	InputSchema map[string]any
	Class       Class
	Reason      string
	allow       map[string]bool
	refuse      map[string]string
	flags       map[string]*pflag.Flag
}

// Registry is the tool set derived from one command tree.
type Registry struct {
	tools map[string]*Tool
}

// LiveToolNames is every live tool's name, sorted: the set cilockd serves a
// verified caller who has not enrolled, beyond the structural routes (the
// coordinator's ruling for P06). It is read from the reviewed table, so the
// structural set is never a second hand-kept list.
func (r *Registry) LiveToolNames() []string {
	var names []string
	for _, t := range r.Tools() {
		if t.Class == Live {
			names = append(names, t.Name)
		}
	}
	sort.Strings(names)
	return names
}

// ToolName derives the MCP tool name from a command path below the root:
// words joined by "_", hyphens kept ("policy from-bundles" ->
// "policy_from-bundles"). Build refuses a tree where two paths collide.
func ToolName(path string) string { return strings.Join(strings.Fields(path), "_") }

// commandPath is c's path without the root's name.
func commandPath(c *cobra.Command) string {
	return strings.TrimSpace(strings.TrimPrefix(c.CommandPath(), c.Root().Name()))
}

// Build walks root and returns one tool per runnable command, hidden ones
// included: a hidden command is still a command the binary runs. A command
// absent from table is classed Deferred with an "unclassified" reason, so an
// unreviewed command is never served; the parity test is what turns that red.
func Build(root *cobra.Command, table map[string]Entry) (*Registry, error) {
	r := &Registry{tools: map[string]*Tool{}}
	var walk func(*cobra.Command) error
	walk = func(c *cobra.Command) error {
		if c != root && c.Runnable() {
			if err := r.add(c, table); err != nil {
				return err
			}
		}
		for _, sub := range c.Commands() {
			if err := walk(sub); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(root); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Registry) add(c *cobra.Command, table map[string]Entry) error {
	path := commandPath(c)
	name := ToolName(path)
	if reservedNames[name] {
		return fmt.Errorf("mcptools: command %q derives the reserved tool name %q", path, name)
	}
	if prev, dup := r.tools[name]; dup {
		return fmt.Errorf("mcptools: commands %q and %q both derive tool %q", prev.Path, path, name)
	}
	flags := CommandFlags(c)
	if _, clash := flags[ArgsProperty]; clash {
		return fmt.Errorf("mcptools: command %q has a flag named %q, which carries positional arguments", path, ArgsProperty)
	}
	e, ok := table[path]
	if !ok || (e.Class != Live && e.Class != Deferred) || e.Reason == "" {
		e = Entry{Class: Deferred, Reason: "unclassified: no reviewed entry in the classification table, so it is never served"}
	}
	t := &Tool{
		Name:        name,
		Path:        path,
		Description: c.Short,
		InputSchema: inputSchema(c, flags),
		Class:       e.Class,
		Reason:      e.Reason,
		allow:       map[string]bool{},
		refuse:      e.Refuse,
		flags:       flags,
	}
	for _, a := range e.Allow {
		t.allow[a] = true
	}
	r.tools[name] = t
	return nil
}

// CommandFlags is every flag a tool call may set on c: c's own flags plus the
// persistent flags of every ancestor except the root. The root's persistent
// flags (log level, profiling, policy hardening) configure the CLI process;
// the daemon owns its process and fixes them itself, so they are not inputs.
// Hidden flags are left out, as they are of the CLI's help.
//
// The nearest definition of a name wins, as it does when cobra merges
// persistent flags (a flag already on the command is not replaced): a child
// flag that shadows an ancestor's keeps the child's type and annotations, and
// a hidden child flag hides the name rather than exposing the ancestor's.
func CommandFlags(c *cobra.Command) map[string]*pflag.Flag {
	out := map[string]*pflag.Flag{}
	seen := map[string]bool{}
	take := func(fs *pflag.FlagSet) {
		fs.VisitAll(func(f *pflag.Flag) {
			if seen[f.Name] {
				return
			}
			seen[f.Name] = true
			if !f.Hidden {
				out[f.Name] = f
			}
		})
	}
	take(c.LocalNonPersistentFlags())
	for p := c; p != nil && p != c.Root(); p = p.Parent() {
		take(p.PersistentFlags())
	}
	return out
}

// takesArgs reports whether c accepts positional arguments at all. Only an
// Args validator that is cobra.NoArgs says no; anything else is checked by
// cobra itself at call time.
func takesArgs(c *cobra.Command) bool {
	return c.Args == nil || reflect.ValueOf(c.Args).Pointer() != reflect.ValueOf(cobra.NoArgs).Pointer()
}

const requiredAnnotation = cobra.BashCompOneRequiredFlag

func inputSchema(c *cobra.Command, flags map[string]*pflag.Flag) map[string]any {
	props := map[string]any{}
	var required []string
	for name, f := range flags {
		props[name] = flagSchema(f)
		if v := f.Annotations[requiredAnnotation]; len(v) == 1 && v[0] == "true" {
			required = append(required, name)
		}
	}
	if takesArgs(c) {
		props[ArgsProperty] = map[string]any{
			keyType: TypeArray,
			"items": map[string]any{keyType: TypeString},
			keyDesc: "positional arguments, as on the command line: " + c.Use,
		}
	}
	s := map[string]any{keyType: TypeObject, "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		sort.Strings(required)
		s["required"] = required
	}
	return s
}

// JSONType maps a pflag value type to the JSON Schema type a caller sends.
// Every type not listed is a string the flag parses itself, as on the
// command line.
func JSONType(pflagType string) string {
	switch pflagType {
	case "bool":
		return TypeBoolean
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "count":
		return TypeInteger
	case "float32", "float64":
		return TypeNumber
	case "stringSlice", "stringArray", "intSlice", "int32Slice", "int64Slice", "uintSlice",
		"boolSlice", "float32Slice", "float64Slice", "durationSlice", "ipSlice":
		return TypeArray
	case "stringToString", "stringToInt", "stringToInt64":
		return TypeObject
	default:
		return TypeString
	}
}

func flagSchema(f *pflag.Flag) map[string]any {
	t := JSONType(f.Value.Type())
	s := map[string]any{keyType: t, keyDesc: f.Usage}
	switch t {
	case TypeArray:
		s["items"] = map[string]any{keyType: TypeString}
	case TypeObject:
		s["additionalProperties"] = map[string]any{keyType: TypeString}
	}
	return s
}

// Tools returns every tool, sorted by name.
func (r *Registry) Tools() []*Tool {
	out := make([]*Tool, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Tool returns the named tool.
func (r *Registry) Tool(name string) (*Tool, bool) {
	t, ok := r.tools[name]
	return t, ok
}
