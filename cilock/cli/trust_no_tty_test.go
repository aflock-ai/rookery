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
	"testing"

	"github.com/stretchr/testify/require"
)

// noTTY makes stdin read as a pipe for the test, as in CI or under an agent.
func noTTY(t *testing.T) {
	t.Helper()
	saved := isInteractive
	isInteractive = func() bool { return false }
	t.Cleanup(func() { isInteractive = saved })
}

// TestTrustWithoutATTYRefusesUnlessYes (design AG-2, Cole 2026-10-20): with
// no terminal to confirm on, `cilock trust` refuses before any session or
// network work, names --yes as the bypass, and exits 1. --yes proceeds, and
// so does --dry-run, which creates nothing. Before this, a non-TTY run
// skipped the confirmation and created the credential. It runs the real
// command, so the guard is proved on the path a user takes.
func TestTrustWithoutATTYRefusesUnlessYes(t *testing.T) {
	noTTY(t)
	run := func(extra ...string) (string, error) {
		var out bytes.Buffer
		c := TrustCmd()
		c.SetOut(&out)
		c.SetErr(&out)
		c.SetArgs(append([]string{"github", "acme/app", "--platform-url", "https://platform.example.invalid"}, extra...))
		err := c.Execute()
		return out.String(), err
	}

	out, err := run()
	require.Error(t, err)
	require.ErrorIs(t, err, errTrustNeedsYes)
	require.Contains(t, err.Error(), "--yes", "the refusal names the bypass flag")
	require.Equal(t, exitFailure, exitCodeFor(err))
	require.Empty(t, out, "refused before printing a plan or asking")

	for _, flag := range []string{"--yes", "-y", "--dry-run"} {
		_, err := run(flag)
		require.NotErrorIs(t, err, errTrustNeedsYes, "%s gets past the no-TTY refusal", flag)
	}

	saved := isInteractive
	isInteractive = func() bool { return true }
	t.Cleanup(func() { isInteractive = saved })
	_, err = run()
	require.NotErrorIs(t, err, errTrustNeedsYes, "control: a terminal is not refused")
}
