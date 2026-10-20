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
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/spf13/cobra"
)

// The exit codes cilock documents (design CLI-6, decided 2026-10-18): verify
// keeps its published 0/1/2, and a usage error is sysexits' EX_USAGE.
const (
	exitFailure = 1
	exitUsage   = 64
)

// exitTable is the one documented table. `cilock help exit-codes` renders it
// and the CLI surface extractor reads it, so the two cannot disagree.
var exitTable = []exitRow{
	{Code: 0, Meaning: "success"},
	{Code: exitFailure, Meaning: "failure or refusal"},
	{Code: 2, Meaning: "verification could not be carried out"},
	{Code: exitUsage, Meaning: "usage error"},
}

// usageError marks an error the command line itself caused: an unknown or
// malformed flag, a wrong argument count, a missing required flag, or a flag
// group broken. It exits 64.
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }
func (usageError) ExitCode() int   { return exitUsage }

// cobraUnknownCommand is how cobra v1.10 words an unknown subcommand of the
// root (command.go legacyArgs). It returns that error from Find, before any
// hook this package can wrap, so it is recognised by its text;
// TestUsageErrorsExit64 fails if cobra rewords it.
const cobraUnknownCommand = "unknown command "

// exitCodeFor is the process exit code for a command's error: a coded error's
// own code (verify's 1 or 2, a usage error's 64), 64 for cobra's unknown
// command, and 1 for every other failure. nil is success.
func exitCodeFor(err error) int {
	if err == nil {
		return 0
	}
	var coded interface{ ExitCode() int }
	if errors.As(err, &coded) {
		return coded.ExitCode()
	}
	if strings.HasPrefix(err.Error(), cobraUnknownCommand) {
		return exitUsage
	}
	return exitFailure
}

// markUsageErrors makes every command-line error in the tree under root a
// usageError: flag parsing through the inherited FlagErrorFunc, argument
// counts by wrapping each command's Args validator. Required flags and flag
// groups are checked in the root's PersistentPreRunE (checkFlagUsage), since
// cobra validates them itself only after the hooks, with plain errors.
func markUsageErrors(root *cobra.Command) {
	root.SetFlagErrorFunc(func(c *cobra.Command, err error) error { return usageError{withFlagSuggestion(c, err)} })
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		// cobra.NoArgs stays itself: the MCP registry reads its identity to
		// decide a tool takes no arguments (mcptools.takesArgs), and its error
		// is cobra's "unknown command" wording, which exitCodeFor maps to 64.
		if orig := c.Args; orig != nil && !isNoArgs(orig) {
			c.Args = func(cmd *cobra.Command, args []string) error {
				if err := orig(cmd, args); err != nil {
					return usageError{err}
				}
				return nil
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func isNoArgs(v cobra.PositionalArgs) bool {
	return reflect.ValueOf(v).Pointer() == reflect.ValueOf(cobra.NoArgs).Pointer()
}

// checkFlagUsage runs cobra's required-flag and flag-group checks early, so a
// violation is a usage error rather than a plain failure.
func checkFlagUsage(cmd *cobra.Command) error {
	if err := cmd.ValidateRequiredFlags(); err != nil {
		return usageError{err}
	}
	if err := cmd.ValidateFlagGroups(); err != nil {
		return usageError{err}
	}
	return nil
}

// exitCodesTopicCmd is `cilock help exit-codes`: a help topic (no Run, no
// subcommands), rendered from exitTable.
func exitCodesTopicCmd() *cobra.Command {
	var b strings.Builder
	b.WriteString("Exit codes cilock returns:\n\n")
	for _, r := range exitTable {
		fmt.Fprintf(&b, "  %3d  %s\n", r.Code, r.Meaning)
	}
	b.WriteString(`
A usage error is a command line cilock could not accept: an unknown command
or flag, a malformed flag value, a wrong number of arguments, a missing
required flag, or flags that may not be combined. A command's own check of
its inputs, once parsed, fails with 1. Exit 2 is verify's: the verification
could not be carried out, as distinct from 1, a policy that denied.`)
	return &cobra.Command{
		Use:               "exit-codes",
		Short:             "The exit codes cilock returns",
		Long:              b.String(),
		DisableAutoGenTag: true,
	}
}
