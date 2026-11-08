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
	"io/fs"
	"os/exec"
	"reflect"
	"strings"
	"syscall"

	"github.com/aflock-ai/rookery/cilock/internal/nodeclient"

	"github.com/spf13/cobra"
)

// The exit codes cilock documents (design CLI-6, decided 2026-10-18; build passthrough and sysexits for cilock's own
// failures, vhclimb 2026-11-07). verify keeps its published 0/1/2. A command `cilock run` wraps exits with its own code,
// passed through unchanged because CI depends on it, so every failure that is cilock's OWN uses a sysexits code
// (64-78) that a build's usual 1 or 2 cannot be mistaken for.
const (
	exitFailure     = 70 // EX_SOFTWARE: a cilock failure no narrower code below names
	exitUsage       = 64 // EX_USAGE
	exitDataErr     = 65 // EX_DATAERR: the evidence itself is refused (an attestation over the size cap)
	exitNoInput     = 66 // EX_NOINPUT: the command to wrap, or an input file, does not exist
	exitUnavailable = 69 // EX_UNAVAILABLE: the platform, Archivista or a timestamp authority did not answer
	exitCantCreat   = 73 // EX_CANTCREAT: an output file could not be created
	exitIOErr       = 74 // EX_IOERR: writing failed (a full disk)
	exitNoPerm      = 77 // EX_NOPERM: a server refused the credential presented
	exitConfig      = 78 // EX_CONFIG: no usable signer or key
)

// exitTable is the one documented table. `cilock help exit-codes` renders it
// and the CLI surface extractor reads it, so the two cannot disagree.
var exitTable = []exitRow{
	{Code: 0, Meaning: "success"},
	{Code: 1, Meaning: "verify: a policy denied (run: also any code the wrapped command exited with)"},
	{Code: 2, Meaning: "verify: verification could not be carried out"},
	{Code: exitUsage, Meaning: "usage error"},
	{Code: exitDataErr, Meaning: "evidence refused (an attestation over --max-attestation-bytes)"},
	{Code: exitNoInput, Meaning: "the command to wrap or an input file does not exist"},
	{Code: exitUnavailable, Meaning: "the platform, Archivista or a timestamp authority did not answer"},
	{Code: exitFailure, Meaning: "any other cilock failure or refusal"},
	{Code: exitCantCreat, Meaning: "an output file could not be created"},
	{Code: exitIOErr, Meaning: "a write failed (disk full)"},
	{Code: exitNoPerm, Meaning: "a server refused the credential presented"},
	{Code: exitConfig, Meaning: "no usable signer or key"},
}

// codedError gives one of cilock's own failures its sysexits code.
type codedError struct {
	code int
	err  error
}

func (e codedError) Error() string { return e.err.Error() }
func (e codedError) Unwrap() error { return e.err }

func withExit(code int, err error) error {
	if err == nil {
		return nil
	}
	return codedError{code, err}
}

// buildExitError is `cilock run`'s failure when the wrapped command exited non-zero: the process exits with the
// command's own code (any cilock failure in the same run is still printed).
type buildExitError struct {
	code int
	err  error
}

func (e buildExitError) Error() string { return e.err.Error() }
func (e buildExitError) Unwrap() error { return e.err }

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

// exitCodeFor is the process exit code for a command's error, by the error's concrete kind only: the wrapped build's
// own code, a usage error's 64, verify's 1 or 2, a remote agent's status, a coded cilock failure, and 70 for any other
// cilock failure. A generic ExitCode() is deliberately not honoured: an *exec.ExitError from a helper cilock ran itself
// (git, a credential helper) carries that helper's code, which is not the build's and must not pass for it.
func exitCodeFor(err error) int {
	if err == nil {
		return 0
	}
	var build buildExitError
	if errors.As(err, &build) {
		return build.code
	}
	var agent *nodeclient.ExitError
	if errors.As(err, &agent) {
		return agent.Code
	}
	var usage usageError
	if errors.As(err, &usage) {
		return exitUsage
	}
	var verify *VerifyExitError
	if errors.As(err, &verify) {
		return verify.Code
	}
	var coded codedError
	if errors.As(err, &coded) {
		return coded.code
	}
	if strings.HasPrefix(err.Error(), cobraUnknownCommand) {
		return exitUsage
	}
	if errors.Is(err, syscall.ENOSPC) {
		return exitIOErr
	}
	var pe *fs.PathError
	if errors.Is(err, exec.ErrNotFound) || errors.As(err, &pe) && pe.Op == "fork/exec" {
		return exitNoInput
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
cilock run passes the wrapped command's exit code through unchanged: a build
that exits 3 makes cilock run exit 3, even when cilock also failed, so a CI
step fails the way the build did. Every failure that is cilock's own uses a
sysexits code (64-78), so it cannot be mistaken for a build's 1 or 2. A usage
error is a command line cilock could not accept: an unknown command or flag,
a malformed flag value, a wrong number of arguments, a missing required flag,
or flags that may not be combined. Exits 1 and 2 are otherwise verify's: 1 a
policy that denied, 2 a verification that could not be carried out.`)
	return &cobra.Command{
		Use:               "exit-codes",
		Short:             "The exit codes cilock returns",
		Long:              b.String(),
		DisableAutoGenTag: true,
	}
}
