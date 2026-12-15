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

package commandrun

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// childEnv runs `env` under the attestor and returns every NAME=value line
// the child printed, and the attestor.
func childEnv(t *testing.T, opts ...Option) (*CommandRun, []string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX env(1)")
	}
	actx, err := attestation.NewContext("command-env", []attestation.Attestor{}, attestation.WithWorkingDir(t.TempDir()))
	if err != nil {
		t.Fatalf("NewContext: %v", err)
	}
	rc := New(append([]Option{WithCommand([]string{"env"}), WithSilent(true)}, opts...)...)
	if err := rc.Attest(actx); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	return rc, strings.Split(strings.TrimSpace(rc.Stdout), "\n")
}

func valuesOf(lines []string, name string) []string {
	var got []string
	for _, l := range lines {
		if n, v, ok := strings.Cut(l, "="); ok && n == name {
			got = append(got, v)
		}
	}
	return got
}

// The command's variables reach the command, replace a name cilock has, and
// never enter cilock's own environment, which the signer and the git
// attestor read (#25802).
func TestCommandEnvReachesOnlyTheWrappedCommand(t *testing.T) {
	t.Setenv("CMD_ENV_SHARED", "from-cilock")
	_, lines := childEnv(t, WithCommandEnv(map[string]string{
		"XDG_CONFIG_HOME": "/elsewhere", "CMD_ENV_ONLY": "child", "CMD_ENV_SHARED": "from-request"}))

	for name, want := range map[string]string{"XDG_CONFIG_HOME": "/elsewhere", "CMD_ENV_ONLY": "child", "CMD_ENV_SHARED": "from-request"} {
		if got := valuesOf(lines, name); len(got) != 1 || got[0] != want {
			t.Errorf("the command saw %s = %q, want exactly %q", name, got, want)
		}
	}
	if v, ok := os.LookupEnv("CMD_ENV_ONLY"); ok {
		t.Errorf("cilock's own environment gained CMD_ENV_ONLY=%q", v)
	}
	if v := os.Getenv("CMD_ENV_SHARED"); v != "from-cilock" {
		t.Errorf("cilock's own CMD_ENV_SHARED became %q", v)
	}
}

// The scrub runs after the command's variables are laid over, so a request
// cannot hand the step the CI OIDC credentials it withholds.
func TestCommandEnvCannotRestoreAScrubbedCredential(t *testing.T) {
	name := CIOIDCCredentialEnvVars()[0]
	_, lines := childEnv(t, WithCommandEnv(map[string]string{name: "value-0123456789abcdef"}))
	if got := valuesOf(lines, name); len(got) != 0 {
		t.Fatalf("the command saw %s through WithCommandEnv", name)
	}
}

// A secret-named variable only the command has is still a secret: its value
// is redacted from what the attestation records.
func TestCommandEnvSecretIsRedactedFromTheOutput(t *testing.T) {
	const secret = "s3cret-value-0123456789abcdef"
	rc, _ := childEnv(t, WithCommandEnv(map[string]string{"DEPLOY_TOKEN": secret}))
	if strings.Contains(rc.Stdout, secret) {
		t.Fatal("the recorded stdout holds the command-only secret's value")
	}
}

// With no command variables the child's environment is cilock's, unchanged.
func TestNoCommandEnvLeavesTheEnvironmentAlone(t *testing.T) {
	rc := New()
	base := []string{"A=1", "B=2"}
	if got := rc.withCommandEnv(base); strings.Join(got, ",") != "A=1,B=2" {
		t.Fatalf("withCommandEnv = %q", got)
	}
}
