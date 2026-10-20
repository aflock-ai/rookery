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

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// TestRootVersionFlag: `cilock --version` prints exactly the first line of
// `cilock version` on stdout (the line release tooling matches), and takes no
// shorthand, since -v already means --verbose on `plan` (design CLI-2, CLI-3).
func TestRootVersionFlag(t *testing.T) {
	root := New()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs([]string{"--" + versionFlag})
	require.NoError(t, root.Execute())
	require.Equal(t, binaryName+" "+Version+"\n", out.String())
	require.Empty(t, errOut.String())

	f := root.Flags().Lookup(versionFlag)
	require.NotNil(t, f)
	require.Empty(t, f.Shorthand, "cobra's default -v would collide with plan -v")
	require.Nil(t, root.Flags().ShorthandLookup("v"))
}

// logsColour logs one line through lg with colour forced, as on a terminal,
// and reports whether an escape sequence reached the output.
func logsColour(lg *logrusLogger) bool {
	var buf bytes.Buffer
	lg.l.Out = &buf
	lg.format.ForceColors = true
	lg.Error("boom")
	return strings.Contains(buf.String(), "\x1b[")
}

// TestNoColor: a non-empty NO_COLOR or --no-color writes no escape sequence
// even where logrus would colour (no-color.org; design CLI-9). The control
// cases prove the probe sees colour when nothing disables it.
func TestNoColor(t *testing.T) {
	require.True(t, logsColour(newLoggerWith("")), "control: colour is on by default")
	require.False(t, logsColour(newLoggerWith("1")))
	require.False(t, logsColour(newLoggerWith("false")), "any non-empty value disables colour")

	parsed := func(env string, args ...string) *logrusLogger {
		lg := newLoggerWith(env)
		cmd := &cobra.Command{Use: "x", Run: func(*cobra.Command, []string) {}}
		bindNoColor(cmd, lg)
		cmd.SetArgs(args)
		require.NoError(t, cmd.Execute())
		return lg
	}
	require.True(t, logsColour(parsed("")), "control: binding the flag alone changes nothing")
	require.False(t, logsColour(parsed("", "--"+noColorFlag)))
	require.False(t, logsColour(parsed("1")), "NO_COLOR is the flag's default")
	require.True(t, logsColour(parsed("1", "--"+noColorFlag+"=false")), "an explicit flag wins over NO_COLOR")

	t.Setenv(noColorEnv, "1")
	f := New().PersistentFlags().Lookup(noColorFlag)
	require.NotNil(t, f, "the root carries --no-color for every command")
	require.Equal(t, "true", f.Value.String(), "the real root reads NO_COLOR")
}
