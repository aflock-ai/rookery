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
	"fmt"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// jsonAliasUsage is --json's help line on a command that also has --format.
const jsonAliasUsage = "Emit JSON: the same as --format json"

// pflagBoolType is the type name pflag gives a bool flag; --json reports it
// so help, the surface and the MCP schema all read it as a switch.
const pflagBoolType = "bool"

// addJSONAliases gives every command under root that reports through
// --format, and has no --json of its own, a --json switch meaning
// --format json (design CLI-4, §5.4 item 3). The two are resolved while
// pflag parses, so no hook is needed and the daemon's tool tree behaves the
// same: --json with --format json is accepted, --json with any other format
// is a usage error, in either order.
func addJSONAliases(root *cobra.Command) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		f := c.LocalNonPersistentFlags().Lookup(formatFlagName)
		if f != nil && !f.Hidden && c.Flags().Lookup(jsonFlag) == nil {
			addJSONAlias(c, f)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

// jsonAlias is the state --json and --format share on one command.
type jsonAlias struct {
	format    pflag.Value // the --format value as the command declared it
	formatDef string      // its default, restored by --json=false
	json      bool        // --json was given true
	// formatGiven records that --format itself was given, apart from its
	// value: an explicit empty --format= is a format other than json, not
	// an omitted one, in either order.
	formatGiven bool
	formatSet   string // the last value --format itself was given
}

func addJSONAlias(c *cobra.Command, format *pflag.Flag) {
	a := &jsonAlias{format: format.Value, formatDef: format.DefValue}
	format.Value = formatGuard{a}
	c.Flags().Var(jsonSwitch{a}, jsonFlag, jsonAliasUsage)
	c.Flags().Lookup(jsonFlag).NoOptDefVal = "true"
}

func jsonFormatConflict(other string) error {
	return fmt.Errorf("--json and --format %q cannot be combined: --json means --format %s", other, formatJSON)
}

// formatGuard wraps --format so a non-JSON format after --json is refused.
type formatGuard struct{ a *jsonAlias }

func (v formatGuard) String() string { return v.a.format.String() }
func (v formatGuard) Type() string   { return v.a.format.Type() }
func (v formatGuard) Set(s string) error {
	if v.a.json && s != formatJSON {
		return jsonFormatConflict(s)
	}
	v.a.formatGiven, v.a.formatSet = true, s
	return v.a.format.Set(s)
}

// jsonSwitch is --json: a bool flag that sets --format json.
type jsonSwitch struct{ a *jsonAlias }

func (v jsonSwitch) String() string   { return strconv.FormatBool(v.a.json) }
func (v jsonSwitch) Type() string     { return pflagBoolType }
func (v jsonSwitch) IsBoolFlag() bool { return true }
func (v jsonSwitch) Set(s string) error {
	on, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	if !on {
		if v.a.json && !v.a.formatGiven {
			v.a.json = false
			return v.a.format.Set(v.a.formatDef)
		}
		v.a.json = false
		return nil
	}
	if v.a.formatGiven && v.a.formatSet != formatJSON {
		return jsonFormatConflict(v.a.formatSet)
	}
	v.a.json = true
	return v.a.format.Set(formatJSON)
}
