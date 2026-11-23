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
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestUsageErrorsExit64 runs every kind of command-line error through the
// real tree and the mapping Execute exits with (design CLI-6, decision 1).
// Each case also checks the error text is cobra's or pflag's own, unchanged.
func TestUsageErrorsExit64(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		text string
	}{
		"unknown flag":          {[]string{"version", "--no-such-flag"}, "unknown flag: --no-such-flag"},
		"unknown shorthand":     {[]string{"version", "-Z"}, "unknown shorthand flag: 'Z' in -Z"},
		"malformed value":       {[]string{"version", "--json=maybe"}, "invalid argument"},
		"flag missing value":    {[]string{"verify", "--policy"}, "flag needs an argument"},
		"unknown command":       {[]string{"no-such-command"}, `unknown command "no-such-command" for "cilock"`},
		"too many arguments":    {[]string{"verify", "a", "b"}, "accepts at most 1 arg(s), received 2"},
		"argument to no-args":   {[]string{"enroll", "agent", "extra"}, `unknown command "extra" for "cilock enroll agent"`},
		"required flag missing": {[]string{"policy", "publish"}, "required flag(s)"},
		"exclusive flags": {[]string{"fetch", "--payload", "--predicate", "x"},
			"if any flags in the group [payload predicate] are set none of the others can be"},
	} {
		t.Run(name, func(t *testing.T) {
			err := executeCmd(tc.args...)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.text)
			require.Equal(t, exitUsage, exitCodeFor(err))
		})
	}
}

// TestExitCodeFor pins the rest of the table: success, verify's coded 1 and 2,
// the wrapped build's own code, the coded cilock failures, and 70 for any other
// failure, wrapped or not.
func TestExitCodeFor(t *testing.T) {
	require.Equal(t, 0, exitCodeFor(nil))
	require.Equal(t, exitFailure, exitCodeFor(errors.New("boom")))
	require.Equal(t, exitFailure, exitCodeFor(fmt.Errorf("ctx: %w", errors.New("boom"))))
	require.Equal(t, 2, exitCodeFor(&VerifyExitError{Code: 2}))
	require.Equal(t, 1, exitCodeFor(fmt.Errorf("verify: %w", &VerifyExitError{Code: 1})))
	require.Equal(t, exitUsage, exitCodeFor(fmt.Errorf("wrapped: %w", usageError{errors.New("bad")})))
	require.Equal(t, exitFailure, exitCodeFor(errors.New("an unknown command word mid-message")),
		"only cobra's leading wording is a usage error")

	// the build's code passes through, whatever else failed in the same run, even one in cilock's own range
	for _, code := range []int{1, 2, 3, 70, 127} {
		require.Equal(t, code, exitCodeFor(buildExitError{code, errors.Join(errors.New("upload"), codedError{exitUnavailable, errors.New("x")})}))
	}
	require.Equal(t, exitConfig, exitCodeFor(fmt.Errorf("w: %w", withExit(exitConfig, errors.New("no signer")))))
	require.Equal(t, exitIOErr, exitCodeFor(fmt.Errorf("write: %w", syscall.ENOSPC)))

	// a helper cilock ran itself (git, a credential helper) exiting 5 is cilock's failure, never a passthrough
	helper := exec.Command("sh", "-c", "exit 5").Run()
	var ee *exec.ExitError
	require.ErrorAs(t, helper, &ee)
	require.Equal(t, exitFailure, exitCodeFor(fmt.Errorf("git status: %w", helper)))
}

// TestOwnCodesNeverCollideWithABuild: every code cilock returns for its own failure is a sysexits code, so a build's
// 1 or 2 passed through cannot be read as one.
func TestOwnCodesNeverCollideWithABuild(t *testing.T) {
	for _, c := range []int{exitFailure, exitUsage, exitDataErr, exitNoInput, exitUnavailable, exitCantCreat, exitIOErr, exitNoPerm, exitConfig} {
		require.True(t, c >= 64 && c <= 78, "%d is outside sysexits", c)
	}
}

// TestExitTableIsTheDecidedOne: the table is 0, 1, 2, 64 with the decided
// meanings, and `cilock help exit-codes` prints every row of it.
func TestExitTableIsTheDecidedOne(t *testing.T) {
	codes := make([]int, 0, len(exitTable))
	for _, r := range exitTable {
		codes = append(codes, r.Code)
	}
	require.Equal(t, []int{0, 1, 2, 64, 65, 66, 69, 70, 73, 74, 77, 78}, codes)

	stdout, _, err := executeCmdOutput("help", "exit-codes")
	require.NoError(t, err)
	for _, r := range exitTable {
		require.Contains(t, stdout, fmt.Sprintf("%3d  %s", r.Code, r.Meaning))
	}
	require.Equal(t, 1, strings.Count(stdout, "usage error\n"), "each row once")
}

// TestRunHelpStatesTheRealFatalExit: `cilock run --help` must not promise
// exit 1 for a fatal attestor error. A cilock failure exits 70 and a failed
// wrapped command passes its own code through (exitCodeFor).
func TestRunHelpStatesTheRealFatalExit(t *testing.T) {
	long := RunCmd().Long
	require.NotContains(t, long, "Fatal (exit 1")
	require.Contains(t, long, fmt.Sprintf("exit %d", exitFailure))
}
