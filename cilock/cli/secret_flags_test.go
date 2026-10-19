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
	"encoding/json"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// secretFlagName is the class #14210 closes: a flag whose name says it carries
// a secret, and whose name does not say it carries a reference to one instead
// (a path, an environment variable's name, a file, or an audience).
var secretFlagName = regexp.MustCompile(`passphrase|password|token|secret|credential`)

func takesSecretLiteral(name string) bool {
	if !secretFlagName.MatchString(name) {
		return false
	}
	for _, suffix := range []string{"-path", "-env", "-file", "-audience"} {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return true
}

// reviewedFlagExemptions are the secret-named flags reviewed as safe to leave
// live. A key is a flag name (every command) or "<command path> --<name>" (that
// command only). Each needs a reason; one that no longer matches a live flag
// fails the guard, so the list cannot rot. A bool flag is exempt by
// construction: it carries no value to leak.
var reviewedFlagExemptions = map[string]string{
	"login --token": "'-' reads stdin and is the documented form; a literal value " +
		"warns while it is parsed (loginTokenValue, cli/login.go)",
	"attestor-secretscan-allowlist-regex":    scannerConfigReason,
	"attestor-secretscan-allowlist-stopword": scannerConfigReason,
	"attestor-secretscan-exclude-glob":       scannerConfigReason,
	"attestor-secretscan-include-glob":       scannerConfigReason,
	"attestor-secretscan-max-decode-layers":  scannerConfigReason,
	"attestor-secretscan-max-file-size-mb":   scannerConfigReason,
	"attestor-secretscan-scope":              scannerConfigReason,
}

const scannerConfigReason = "configures the secretscan attestor: 'secret' is the attestor's name, " +
	"and the value is scanner configuration, not a credential"

// TestEverySecretFlagIsDeprecatedOrExempt is the #14210 guard, quantified over
// the committed surface (TestCLISurfaceSnapshotIsCurrent holds it equal to the
// binary): every live flag that takes a secret literal is a deprecated alias of
// a safe sibling, or carries a reviewed exemption.
func TestEverySecretFlagIsDeprecatedOrExempt(t *testing.T) {
	raw, err := os.ReadFile(cliSurfaceFile)
	require.NoError(t, err)
	var doc struct {
		Commands []surfaceCmd `json:"commands"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))

	used := map[string]bool{}
	var violations []string
	for _, c := range doc.Commands {
		path := strings.Join(c.Path, " ")
		for _, f := range c.Flags {
			if !takesSecretLiteral(f.Name) || f.Kind == "bool" {
				continue
			}
			if f.Deprecated {
				if _, listed := options.LiteralSecretFlags[f.Name]; !listed {
					violations = append(violations, path+" --"+f.Name+" is deprecated without a notice naming its safe sibling")
				}
				continue
			}
			if key := path + " --" + f.Name; reviewedFlagExemptions[key] != "" {
				used[key] = true
				continue
			}
			if reviewedFlagExemptions[f.Name] != "" {
				used[f.Name] = true
				continue
			}
			violations = append(violations, path+" --"+f.Name+" takes a secret as a literal value: "+
				"add a -path/-env sibling and deprecate it (options.LiteralSecretFlags), or exempt it with a reason")
		}
	}
	for key := range reviewedFlagExemptions {
		if !used[key] {
			violations = append(violations, "exemption "+key+" matches no live flag: delete it")
		}
	}
	sort.Strings(violations)
	require.Empty(t, violations)
}

// literalCase is one command that accepts one literal-secret flag.
type literalCase struct {
	path   []string
	flag   string
	notice string
}

// literalSecretCases is every (command, flag) pair in the live tree that takes
// a literal secret: each options.LiteralSecretFlags flag wherever it is
// registered, plus login --token.
func literalSecretCases(t *testing.T) []literalCase {
	t.Helper()
	var cases []literalCase
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		for name, notice := range options.LiteralSecretFlags {
			if c.Flags().Lookup(name) != nil {
				cases = append(cases, literalCase{path: path, flag: name, notice: notice})
			}
		}
		for _, sub := range c.Commands() {
			walk(sub, append(append([]string{}, path...), sub.Name()))
		}
	}
	walk(New(), nil)
	cases = append(cases, literalCase{path: []string{"login"}, flag: "token", notice: loginTokenNotice})
	seen := map[string]bool{}
	for _, c := range cases {
		seen[c.flag] = true
	}
	for name := range options.LiteralSecretFlags {
		require.True(t, seen[name], "--%s is in LiteralSecretFlags but no command registers it", name)
	}
	return cases
}

// captureStdio runs fn with os.Stdout and os.Stderr redirected, and returns
// what each received. Cobra resolves its default writers from these variables
// at write time, so a command with no SetOut/SetErr is captured exactly as the
// shipped binary writes.
func captureStdio(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	read := func(r *os.File, into *bytes.Buffer, done chan<- struct{}) {
		_, _ = io.Copy(into, r)
		close(done)
	}
	outR, outW, err := os.Pipe()
	require.NoError(t, err)
	errR, errW, err := os.Pipe()
	require.NoError(t, err)
	var outBuf, errBuf bytes.Buffer
	outDone, errDone := make(chan struct{}), make(chan struct{})
	go read(outR, &outBuf, outDone)
	go read(errR, &errBuf, errDone)
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	func() {
		defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
		fn()
	}()
	require.NoError(t, outW.Close())
	require.NoError(t, errW.Close())
	<-outDone
	<-errDone
	return outBuf.String(), errBuf.String()
}

// TestLiteralSecretWarnsOnStderrAndNeverEchoesTheValue passes a literal through
// every literal-secret flag on every command that has it. The literal must keep
// working (the flag is an alias, not removed), the warning must reach stderr
// while the arguments are parsed (cobra parses before any hook or RunE, so
// before the value is sent anywhere), it must name the flag and the safe
// form, and the value must appear on neither stream.
func TestLiteralSecretWarnsOnStderrAndNeverEchoesTheValue(t *testing.T) {
	cases := literalSecretCases(t)
	require.NotEmpty(t, cases)
	for _, tc := range cases {
		name := strings.Join(tc.path, " ") + " --" + tc.flag
		t.Run(name, func(t *testing.T) {
			literal := "s3cr3t-literal-14210-" + tc.flag
			cmd, _, err := New().Find(tc.path)
			require.NoError(t, err)
			var parseErr error
			stdout, stderr := captureStdio(t, func() {
				parseErr = cmd.ParseFlags([]string{"--" + tc.flag, literal})
			})
			require.NoError(t, parseErr)
			require.Equal(t, literal, cmd.Flags().Lookup(tc.flag).Value.String(), "the literal must still be accepted")
			require.Contains(t, stderr, "--"+tc.flag)
			require.Contains(t, stderr, tc.notice)
			require.NotContains(t, stderr, literal)
			require.NotContains(t, stdout, literal)
			require.NotContains(t, stdout, tc.notice, "the warning belongs on stderr")
		})
	}
}

// TestSafeSecretFormsDoNotWarn: `login --token -` is the safe form, and the
// keyless path fills --signer-fulcio-token itself after parsing. Neither is a
// literal the operator typed, so neither may warn.
func TestSafeSecretFormsDoNotWarn(t *testing.T) {
	login, _, err := New().Find([]string{"login"})
	require.NoError(t, err)
	stdout, stderr := captureStdio(t, func() {
		require.NoError(t, login.ParseFlags([]string{"--token", "-"}))
	})
	require.Empty(t, stdout)
	require.Empty(t, stderr)

	for _, path := range [][]string{{"run"}, {"attest"}, {"sign"}, {"verify"}} {
		cmd, _, err := New().Find(path)
		require.NoError(t, err)
		stdout, stderr := captureStdio(t, func() {
			require.NoError(t, cmd.ParseFlags(nil))
			require.NoError(t, cmd.Flags().Set("signer-fulcio-token", "minted-by-keyless-14210"))
		})
		require.Empty(t, stdout, path)
		require.Empty(t, stderr, path)
	}
}
