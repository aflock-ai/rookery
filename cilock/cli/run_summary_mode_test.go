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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The wrapped build in these tests: known bytes on both streams, the last
// stderr write without a trailing newline, and a chosen exit code.
const (
	buildStdout = "build: compiling a\nbuild: compiling b\n"
	buildStderr = "warn: deprecated flag\nerror: main.c:12: expected semicolon"
)

func buildScript(exit string) string {
	return "printf '" + strings.ReplaceAll(buildStdout, "\n", `\n`) + "'; " +
		"printf '" + strings.ReplaceAll(buildStderr, "\n", `\n`) + "' >&2; exit " + exit
}

type summaryRun struct {
	stdout, stderr []byte
	exit           int
}

// runCilockSummary runs this test binary as cilock (TestMain, cliReexecEnv)
// over `sh -c script` in an environment holding only what the case sets, so
// an ambient CI variable on the machine running the tests cannot pick the
// mode.
func runCilockSummary(t *testing.T, env []string, script string, args ...string) summaryRun {
	t.Helper()
	dir := t.TempDir()
	key := generateTestKey(t, dir)
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	// A CI build runs in a checkout, and auto-detection attaches the git
	// attestor to one; give the step a real repository with an origin.
	for _, g := range [][]string{
		{"init", "-q"},
		{"remote", "add", "origin", "https://github.com/example/app.git"},
		{"-c", "user.email=ci@example.com", "-c", "user.name=ci", "commit", "-q", "--allow-empty", "-m", "init"},
	} {
		c := exec.Command("git", g...) //nolint:gosec // G204: fixed test arguments
		c.Dir = work
		c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + filepath.Join(dir, ".gitconfig")}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", g, err, out)
		}
	}
	argv := append([]string{"run", "--offline", "--step", "build", "-k", key,
		"-o", filepath.Join(dir, "out.json")}, args...)
	argv = append(argv, "--", "sh", "-c", script)
	cmd := exec.Command(os.Args[0], argv...) //nolint:gosec // G204: the test binary re-executed as cilock
	cmd.Dir = work
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"XDG_CONFIG_HOME=" + filepath.Join(dir, ".config"),
		"CILOCK_SKIP_VERSION_CHECK=1",
		"CILOCK_NO_TELEMETRY=1",
		cliReexecEnv + "=1",
	}, env...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	r := summaryRun{stdout: so.Bytes(), stderr: se.Bytes()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		r.exit = ee.ExitCode()
	default:
		t.Fatalf("run cilock: %v", err)
	}
	return r
}

// cilockLines is stderr with the wrapped command's bytes removed: what cilock
// itself printed.
func cilockLines(t *testing.T, r summaryRun) []string {
	t.Helper()
	rest := strings.Replace(string(r.stderr), buildStderr, "", 1)
	var out []string
	for _, l := range strings.Split(rest, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func skipWithoutSh(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the wrapped build is a POSIX sh script")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
}

// #12581 acceptance 1: under a CI default, a successful step prints at most
// three cilock lines, none of them the full summary.
func TestRunSummaryCIDefaultIsShort(t *testing.T) {
	skipWithoutSh(t)
	for _, env := range [][]string{{"CI=true"}, {"JENKINS_URL=http://jenkins.local/"}, {"GITLAB_CI=true"}} {
		t.Run(env[0], func(t *testing.T) {
			r := runCilockSummary(t, env, buildScript("0"))
			if r.exit != 0 {
				t.Fatalf("exit %d:\n%s", r.exit, r.stderr)
			}
			lines := cilockLines(t, r)
			if len(lines) > 3 || len(lines) == 0 {
				t.Fatalf("want 1..3 cilock lines under %v, got %d:\n%s", env, len(lines), strings.Join(lines, "\n"))
			}
			if bytes.Contains(r.stderr, []byte("cilock run summary:")) || bytes.Contains(r.stderr, []byte("to reach")) {
				t.Fatalf("full summary printed under %v:\n%s", env, r.stderr)
			}
			if !bytes.Contains(r.stderr, []byte("build")) || !bytes.Contains(r.stderr, []byte("command exit 0")) {
				t.Fatalf("short line must name the step and the verdict:\n%s", r.stderr)
			}
		})
	}
}

// #12581: interactive runs keep the full summary, and --summary full or
// CILOCK_SUMMARY=full restores it under CI.
func TestRunSummaryFullWhenInteractiveOrAsked(t *testing.T) {
	skipWithoutSh(t)
	cases := map[string]struct {
		env  []string
		args []string
	}{
		"interactive":        {},
		"flag under CI":      {env: []string{"CI=true"}, args: []string{"--summary", "full"}},
		"env var under CI":   {env: []string{"CI=true", "CILOCK_SUMMARY=full"}},
		"flag beats env var": {env: []string{"CILOCK_SUMMARY=none"}, args: []string{"--summary=full"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := runCilockSummary(t, tc.env, buildScript("0"), tc.args...)
			if r.exit != 0 {
				t.Fatalf("exit %d:\n%s", r.exit, r.stderr)
			}
			if !bytes.Contains(r.stderr, []byte("cilock run summary:")) || !bytes.Contains(r.stderr, []byte("standards:  ")) {
				t.Fatalf("want the full summary:\n%s", r.stderr)
			}
			// #14623: the next steps are behind --explain.
			if bytes.Contains(r.stderr, []byte("to reach")) || !bytes.Contains(r.stderr, []byte("--explain")) {
				t.Fatalf("the full summary must point at --explain, not print the steps:\n%s", r.stderr)
			}
		})
	}
}

// #14623: --explain prints the standards block the full summary used to carry
// on every run.
func TestRunExplainPrintsTheStandardsBlock(t *testing.T) {
	skipWithoutSh(t)
	r := runCilockSummary(t, nil, buildScript("0"), "--explain")
	if r.exit != 0 {
		t.Fatalf("exit %d:\n%s", r.exit, r.stderr)
	}
	for _, want := range []string{"cilock run summary:", "standards: observed ceilings, NOT verified levels", "to reach"} {
		if !bytes.Contains(r.stderr, []byte(want)) {
			t.Fatalf("--explain output lacks %q:\n%s", want, r.stderr)
		}
	}
}

// #12581 acceptance 3: --summary none (or CILOCK_SUMMARY=none) prints nothing
// from cilock on success; a failure still says so.
func TestRunSummaryNone(t *testing.T) {
	skipWithoutSh(t)
	for name, tc := range map[string]struct{ env, args []string }{
		"flag":    {env: []string{"CI=true"}, args: []string{"--summary", "none"}},
		"env var": {env: []string{"CILOCK_SUMMARY=none"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := runCilockSummary(t, tc.env, buildScript("0"), tc.args...)
			if r.exit != 0 {
				t.Fatalf("exit %d:\n%s", r.exit, r.stderr)
			}
			if lines := cilockLines(t, r); len(lines) != 0 {
				t.Fatalf("--summary none printed %d cilock lines on success:\n%s", len(lines), strings.Join(lines, "\n"))
			}

			r = runCilockSummary(t, tc.env, buildScript("3"), tc.args...)
			if r.exit == 0 {
				t.Fatal("a failing build must fail the run")
			}
			if !bytes.Contains(r.stderr, []byte("exit")) || len(cilockLines(t, r)) == 0 {
				t.Fatalf("--summary none must still report the failure:\n%s", r.stderr)
			}
		})
	}
}

// #12581 acceptance 2 and proposal 3: the wrapped command's own stdout and
// stderr are byte-identical to the run without cilock, for a passing and a
// failing build, under every summary mode.
func TestRunWrappedOutputUntouchedBySummaryMode(t *testing.T) {
	skipWithoutSh(t)
	for _, exit := range []string{"0", "3"} {
		bare := exec.Command("sh", "-c", buildScript(exit)) //nolint:gosec // G204: fixed test script
		var so, se bytes.Buffer
		bare.Stdout, bare.Stderr = &so, &se
		_ = bare.Run()
		if so.String() != buildStdout || se.String() != buildStderr {
			t.Fatalf("baseline drifted: %q / %q", so.String(), se.String())
		}
		for name, tc := range map[string]struct{ env, args []string }{
			"CI default":  {env: []string{"CI=true"}},
			"interactive": {},
			"none":        {env: []string{"CI=true"}, args: []string{"--summary", "none"}},
		} {
			t.Run(name+"/exit"+exit, func(t *testing.T) {
				r := runCilockSummary(t, tc.env, buildScript(exit), tc.args...)
				if !bytes.Equal(r.stdout, so.Bytes()) {
					t.Fatalf("stdout differs from the bare run:\n got %q\nwant %q", r.stdout, so.Bytes())
				}
				if !bytes.Contains(r.stderr, se.Bytes()) {
					t.Fatalf("the build's stderr is not intact:\n got %q\nwant it to contain %q", r.stderr, se.Bytes())
				}
				if name == "none" && !bytes.HasPrefix(r.stderr, se.Bytes()) {
					t.Fatalf("under none nothing may precede the build's stderr:\n%q", r.stderr)
				}
				if name == "none" && exit == "0" && !bytes.Equal(r.stderr, se.Bytes()) {
					t.Fatalf("under none a passing run's stderr must equal the bare run's:\n got %q\nwant %q", r.stderr, se.Bytes())
				}
			})
		}
	}
}

// #12581 proposal 4: --json keeps the full structured summary on stdout
// whatever the human summary mode.
func TestRunSummaryJSONStaysFull(t *testing.T) {
	skipWithoutSh(t)
	r := runCilockSummary(t, []string{"CI=true"}, buildScript("0"), "--json")
	if r.exit != 0 {
		t.Fatalf("exit %d:\n%s", r.exit, r.stderr)
	}
	var got map[string]any
	if err := json.Unmarshal(r.stdout, &got); err != nil {
		t.Fatalf("stdout is not the JSON summary: %v\n%s", err, r.stdout)
	}
	for _, k := range []string{"step", "attestors", "standards", "wrapped_command"} {
		if _, ok := got[k]; !ok {
			t.Errorf("JSON summary lost %q under the CI default: %s", k, r.stdout)
		}
	}
	if bytes.Contains(r.stderr, []byte("cilock run summary:")) {
		t.Fatalf("the human summary on stderr should follow the CI default:\n%s", r.stderr)
	}
}

// #12581 acceptance 4: --help names the flag, its values and the env var, on
// both commands that print the run summary.
func TestRunSummaryFlagInHelp(t *testing.T) {
	for _, sub := range []string{"run", "attest"} {
		var out bytes.Buffer
		cmd := New()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{sub, "--help"})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"--summary", "full", "short", "none", "CILOCK_SUMMARY", "--explain"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("cilock %s --help is missing %q", sub, want)
			}
		}
	}
}
