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
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// TestTrustPromptGoesToStderr: `cilock trust`'s question, plan and
// confirmation are written to stderr only, and the answer is still read from
// stdin (design CLI-5). stdout stays for the result.
func TestTrustPromptGoesToStderr(t *testing.T) {
	for answer, want := range map[string]bool{"y\n": true, "yes\n": true, "n\n": false, "": false} {
		var stdout, stderr bytes.Buffer
		c := &cobra.Command{}
		c.SetOut(&stdout)
		c.SetErr(&stderr)
		c.SetIn(strings.NewReader(answer))
		got := askTrust(c, "https://platform.example.test",
			&options.ResolvedTrust{Name: "gh-acme-app", IssuerURL: "https://token.actions.githubusercontent.com"})
		require.Equal(t, want, got, "answer %q", answer)
		require.Empty(t, stdout.String(), "nothing of the prompt reaches stdout")
		require.Contains(t, stderr.String(), "Trust this identity on")
		require.Contains(t, stderr.String(), "gh-acme-app")
		require.Contains(t, stderr.String(), "Proceed? [y/N] ")
	}
	require.False(t, promptReachesStdout(), "the surface fact reads the same behaviour")
}
