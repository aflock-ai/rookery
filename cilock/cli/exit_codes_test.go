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
	"strings"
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
// and 1 for any other failure, wrapped or not.
func TestExitCodeFor(t *testing.T) {
	require.Equal(t, 0, exitCodeFor(nil))
	require.Equal(t, exitFailure, exitCodeFor(errors.New("boom")))
	require.Equal(t, exitFailure, exitCodeFor(fmt.Errorf("ctx: %w", errors.New("boom"))))
	require.Equal(t, 2, exitCodeFor(&VerifyExitError{Code: 2}))
	require.Equal(t, 1, exitCodeFor(fmt.Errorf("verify: %w", &VerifyExitError{Code: 1})))
	require.Equal(t, exitUsage, exitCodeFor(fmt.Errorf("wrapped: %w", usageError{errors.New("bad")})))
	require.Equal(t, exitFailure, exitCodeFor(errors.New("an unknown command word mid-message")),
		"only cobra's leading wording is a usage error")
}

// TestExitTableIsTheDecidedOne: the table is 0, 1, 2, 64 with the decided
// meanings, and `cilock help exit-codes` prints every row of it.
func TestExitTableIsTheDecidedOne(t *testing.T) {
	require.Equal(t, []exitRow{
		{0, "success"}, {1, "failure or refusal"},
		{2, "verification could not be carried out"}, {64, "usage error"},
	}, exitTable)

	stdout, _, err := executeCmdOutput("help", "exit-codes")
	require.NoError(t, err)
	for _, r := range exitTable {
		require.Contains(t, stdout, fmt.Sprintf("%3d  %s", r.Code, r.Meaning))
	}
	require.Equal(t, 1, strings.Count(stdout, "usage error\n"), "each row once")
}
