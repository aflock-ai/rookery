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

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/secretscan"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// #11397: secretscan is renamed cred-leak. Every spelling of the old name
// still works and warns once on stderr, naming the new spelling and the
// release that removes the old one (docs/design/rename-secretscan-to-cred-leak.md
// 4.6, removal moved to 6.0 by docs/design/planned/rename-secretscan-l5-timing.md).
const (
	wantNameWarning = "-a secretscan is deprecated and is removed in cilock 6.0; use -a cred-leak"
	credLeakType    = "https://aflock.ai/attestations/cred-leak/v0.2"
)

// recordedTypes is every attestation type in the signed collection at path.
func recordedTypes(t *testing.T, path string) []string {
	t.Helper()
	env := readEnvelope(t, path)
	var st struct {
		Predicate struct {
			Attestations []struct {
				Type string `json:"type"`
			} `json:"attestations"`
		} `json:"predicate"`
	}
	require.NoError(t, json.Unmarshal(env.Payload, &st))
	out := make([]string, 0, len(st.Predicate.Attestations))
	for _, a := range st.Predicate.Attestations {
		out = append(out, a.Type)
	}
	return out
}

func countType(types []string, want string) int {
	n := 0
	for _, ty := range types {
		if ty == want {
			n++
		}
	}
	return n
}

func TestCredLeakIsTheRegisteredName(t *testing.T) {
	require.Equal(t, "cred-leak", secretscan.Name)
	_, ok := attestation.FactoryByName("cred-leak")
	require.True(t, ok, "-a cred-leak must resolve in this binary before anything tells a user to type it")
}

// Every way the CLI accepts an attestor name: short and long flag, with and
// without '=', a comma list, a repeat, and the old name beside the new one.
// cilock has no config file (internal/options/resolve.go:14), so the flag is
// the only source an operator controls.
func TestDeprecatedSecretscanNameWarnsOnceAndStillRecords(t *testing.T) {
	skipWithoutSh(t)
	cases := map[string][]string{
		"short":            {"-a", "secretscan"},
		"short equals":     {"-a=secretscan"},
		"long":             {"--attestations", "secretscan"},
		"long equals":      {"--attestations=secretscan"},
		"comma list":       {"-a", "git,secretscan"},
		"repeated":         {"-a", "secretscan", "-a", "secretscan"},
		"repeated in list": {"-a", "secretscan,secretscan"},
		"beside new name":  {"-a", "secretscan", "-a", "cred-leak"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "collection.json")
			r := runCilockSummary(t, []string{"CI=true"}, buildScript("0"), append(args, "-o", out)...)
			require.Equal(t, 0, r.exit, string(r.stderr))
			require.Equal(t, 1, strings.Count(string(r.stderr), wantNameWarning),
				"the warning is printed exactly once per run:\n%s", r.stderr)
			require.NotContains(t, string(r.stdout), "deprecated", "the warning goes to stderr")
			require.Equal(t, 1, countType(recordedTypes(t, out), credLeakType),
				"the old name records the cred-leak attestation, once")
		})
	}
}

func TestCredLeakNameDoesNotWarn(t *testing.T) {
	skipWithoutSh(t)
	out := filepath.Join(t.TempDir(), "collection.json")
	r := runCilockSummary(t, []string{"CI=true"}, buildScript("0"), "-a", "cred-leak", "-o", out)
	require.Equal(t, 0, r.exit, string(r.stderr))
	// The wrapped build prints "deprecated flag" itself; look only for ours.
	require.NotContains(t, string(r.stderr), wantNameWarning, string(r.stderr))
	require.NotContains(t, string(r.stderr), "has been deprecated", string(r.stderr))
	require.Equal(t, 1, countType(recordedTypes(t, out), credLeakType))
}

// An old flag reaches the attestor: fail-on-detection under its old spelling
// still fails the run on a planted key, and its notice names the new flag and
// the removal release, once.
func TestDeprecatedSecretscanFlagStillTakesEffect(t *testing.T) {
	skipWithoutSh(t)
	out := filepath.Join(t.TempDir(), "collection.json")
	r := runCilockSummary(t, []string{"CI=true"}, plantScript(),
		"-a", "cred-leak", "--attestor-secretscan-fail-on-detection", "-o", out)
	require.NotEqual(t, 0, r.exit, "the old flag spelling must still fail the run on a finding:\n%s", r.stderr)
	notice := "Flag --attestor-secretscan-fail-on-detection has been deprecated, " +
		"use --attestor-cred-leak-fail-on-detection; the secretscan spellings are removed in cilock 6.0"
	require.Equal(t, 1, strings.Count(string(r.stderr), notice), string(r.stderr))
	require.NotContains(t, string(r.stderr), wantNameWarning, "-a cred-leak was typed; only the flag warns")
}

// Every option cred-leak registers has a hidden, deprecated old spelling that
// shares its value, on every command that registers attestor flags, and its
// notice is printed once when parsed. The option list comes from the registry,
// so an option added later is covered without editing this test.
func TestEveryDeprecatedSecretscanFlagAliasesItsCredLeakFlag(t *testing.T) {
	opts := attestation.AttestorOptions("cred-leak")
	require.NotEmpty(t, opts)
	for _, mk := range []func() *cobra.Command{RunCmd, AttestCmd} {
		for _, opt := range opts {
			cmd := mk()
			oldName := "attestor-secretscan-" + opt.Name()
			newName := "attestor-cred-leak-" + opt.Name()
			oldF, newF := cmd.Flags().Lookup(oldName), cmd.Flags().Lookup(newName)
			require.NotNil(t, newF, "%s: --%s", cmd.Name(), newName)
			require.NotNil(t, oldF, "%s: --%s must still parse", cmd.Name(), oldName)
			require.True(t, oldF.Hidden, "--%s is hidden from help", oldName)
			require.Contains(t, oldF.Deprecated, "use --"+newName)
			require.Contains(t, oldF.Deprecated, "removed in cilock 6.0")
			require.Same(t, newF.Value, oldF.Value, "--%s and --%s are one value", oldName, newName)
			require.Equal(t, newF.NoOptDefVal, oldF.NoOptDefVal, "a bare boolean old flag still parses")

			var buf bytes.Buffer
			cmd.SetOut(&buf)
			cmd.SetErr(&buf)
			arg := "--" + oldName + "=" + sampleValue(t, newF.Value.Type())
			require.NoError(t, cmd.ParseFlags([]string{arg}), arg)
			require.Equal(t, 1, strings.Count(buf.String(), "Flag --"+oldName+" has been deprecated"), buf.String())
			require.True(t, cmd.Flags().Changed(oldName))
		}
	}
}

func sampleValue(t *testing.T, typ string) string {
	t.Helper()
	switch typ {
	case "bool":
		return "true"
	case "int":
		return "7"
	case "duration":
		return "3s"
	default:
		return "x"
	}
}

// The removal backstop: 6.0 removes the old spellings (rename-secretscan-l5-timing.md,
// decision C). Once this tree's VERSION reaches 6, this fails until the alias
// is gone. Outside the monorepo there is no VERSION file and it skips.
func TestSecretscanAliasTripwire(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "VERSION"))
	if os.IsNotExist(err) {
		t.Skip("no monorepo VERSION file")
	}
	require.NoError(t, err)
	major, err := strconv.Atoi(strings.SplitN(strings.TrimSpace(string(raw)), ".", 2)[0])
	require.NoError(t, err)
	if major >= 6 {
		require.Empty(t, options.DeprecatedAttestorNames,
			"cilock %s still accepts the secretscan spellings; 6.0 removes them (#11397)", raw)
	}
}
