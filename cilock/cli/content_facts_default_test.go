// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	_ "github.com/aflock-ai/rookery/plugins/attestors/content-facts"
	"github.com/stretchr/testify/require"
)

var preflightAttestations = regexp.MustCompile(`attestations \(operator \+ detected\): \[([^\]]*)\]`)

// runAttestorsFor runs `cilock run --validate-only` with flags and returns the
// attestor list it would run, as the pre-flight prints it.
func runAttestorsFor(t *testing.T, flags ...string) []string {
	t.Helper()
	isolateAgentConfig(t)
	dir := t.TempDir()
	key := generateTestKey(t, dir)
	args := append([]string{"--offline", "--step", "build", "-k", key, "-d", dir, "--validate-only"}, flags...)
	cmd := RunCmd()
	cmd.SetArgs(append(args, "--", "true"))
	_, stderr, err := inventoryCapture(t, func() error { return cmd.ExecuteContext(t.Context()) })
	require.NoError(t, err)
	m := preflightAttestations.FindStringSubmatch(stderr)
	require.NotNil(t, m, "no pre-flight attestor list in:\n%s", stderr)
	return strings.Fields(m[1])
}

func unsetContentFactsEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CILOCK_CONTENT_FACTS", "")
	require.NoError(t, os.Unsetenv("CILOCK_CONTENT_FACTS"))
}

// A traced run with cilock's default attestors attaches content-facts and
// changes nothing else: the traced list is the untraced list plus
// content-facts. An untraced run does not attach it.
func TestTracedRunAttachesContentFactsByDefault(t *testing.T) {
	unsetContentFactsEnv(t)
	untraced := runAttestorsFor(t)
	traced := runAttestorsFor(t, "--trace")

	require.NotContains(t, untraced, "content-facts", "an untraced run must not attach content-facts")
	require.Contains(t, traced, "content-facts", "a traced run must attach content-facts by default")
	rest := slices.DeleteFunc(slices.Clone(traced), func(s string) bool { return s == "content-facts" })
	slices.Sort(rest)
	want := slices.Clone(untraced)
	slices.Sort(want)
	require.Equal(t, want, rest, "tracing must add content-facts and nothing else")
}

// An explicit -a list is exact: a traced run with -a runs no detection, so it
// gets content-facts only by naming it.
func TestTracedRunKeepsAnExplicitAttestorList(t *testing.T) {
	unsetContentFactsEnv(t)
	require.Equal(t, []string{"environment"}, runAttestorsFor(t, "--trace", "-a", "environment"))
	require.Equal(t, []string{"environment", "content-facts"},
		runAttestorsFor(t, "--trace", "-a", "environment", "-a", "content-facts"))
	require.NotContains(t, runAttestorsFor(t, "--trace", "--workload", "manual"), "content-facts",
		"--workload manual turns detection off, traced or not")
}

// The opt-in that predates the default still works on an untraced run.
func TestContentFactsEnvStillOptsInWithoutTrace(t *testing.T) {
	t.Setenv("CILOCK_CONTENT_FACTS", "1")
	require.Contains(t, runAttestorsFor(t), "content-facts")
}
