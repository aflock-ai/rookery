// jade:ring local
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

package options

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

type arrayHolder struct{ got []string }

func parseArrayFlags(t *testing.T, opt registry.Configurer, args ...string) []string {
	t.Helper()
	cmd := &cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { return nil }}
	setters := addFlags("attestor", "command-run", []registry.Configurer{opt}, map[string][]func(*arrayHolder) (*arrayHolder, error){}, cmd)
	require.NoError(t, cmd.ParseFlags(args))
	h, err := registry.SetOptions(&arrayHolder{}, setters["command-run"]...)
	require.NoError(t, err)
	return h.got
}

func setArray(h *arrayHolder, v []string) (*arrayHolder, error) { h.got = v; return h, nil }

// docs/design/commandrun-keep-arg.md, "Multi-value parsing": the verbatim
// array kind takes each occurrence as one value, byte for byte. A comma or a
// double quote is part of the value, not CSV syntax.
func TestStringArrayOptionTakesEachOccurrenceVerbatim(t *testing.T) {
	opt := registry.StringArrayConfigOption("keep-arg", "d", nil, setArray)
	got := parseArrayFlags(t, opt,
		"--attestor-command-run-keep-arg", "-Dmodules=a,b",
		"--attestor-command-run-keep-arg", `say "hi"`,
		"--attestor-command-run-keep-arg=codex:getLatestBuild@secretStoreBuild",
		"--attestor-command-run-keep-arg", " padded ",
	)
	require.Equal(t, []string{"-Dmodules=a,b", `say "hi"`, "codex:getLatestBuild@secretStoreBuild", " padded "}, got)
}

// The CSV slice kind is unchanged for the options that already use it.
func TestStringSliceOptionStillSplitsOnCommas(t *testing.T) {
	opt := registry.StringSliceConfigOption("glob", "d", nil, setArray)
	require.False(t, opt.Verbatim())
	got := parseArrayFlags(t, opt, "--attestor-command-run-glob", "a,b")
	require.Equal(t, []string{"a", "b"}, got)
}
