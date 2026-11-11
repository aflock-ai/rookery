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
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The error-UX corpus: cilock driven through the ways a run fails in the field. Every failure must say what went wrong
// and what to do next, exit with the documented code (`cilock help exit-codes`), and print no Go stack trace and no
// bare errno. One row per failure mode; QAUX_ERRUX_PROBE=1 prints every row's message instead of failing (to read the
// corpus as a whole).

type erruxCase struct {
	name string
	// args builds the command line; dir is a fresh temp dir, key a signing key in it, srv a local HTTP server that
	// answers 401 (an expired or revoked credential).
	args func(dir, key, srv string) []string
	env  map[string]string
	want int    // exit code
	goos string // only on this GOOS ("" = any)
	// needs: a phrase the message must carry for this mode (what went wrong), lowercase
	needs []string
}

// nextStep: a message tells the operator what to do when it carries one of these (an imperative, a flag to change, or
// a command to run).
var nextStep = regexp.MustCompile(`(?i)\b(run|re-?run|set|pass|use|add|remove|check|try|install|log ?in|see|enable|grant|free|point|give|retry|drop|raise|lower|split)\b|--[a-z]`)

// rawLeak: what an operator should never be shown on its own.
var rawLeak = regexp.MustCompile(`goroutine \d+ \[|panic:|runtime error:|\.go:\d+ \+0x|\berrno\b|\bE[A-Z]{3,}\b \(|syscall\.Errno`)

// tracerRan: command-run's summary.coverage when a tracer actually ran.
var tracerRan = regexp.MustCompile(`"tracer"\s*:\s*"(ebpf|ptrace)`)

// tracedRun reports whether the signed outfile records a trace. The run report goes to the process's own stderr,
// not the command's writer, so the envelope is the record the test can read.
func tracedRun(t *testing.T, outfile string) bool {
	t.Helper()
	b, err := os.ReadFile(outfile) // #nosec G304 -- the test's own temp dir
	if err != nil {
		return false
	}
	var env struct {
		Payload []byte `json:"payload"`
	}
	if json.Unmarshal(b, &env) != nil {
		return false
	}
	return tracerRan.Match(env.Payload)
}

func unreachable(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close() // nothing listens there now
	return "http://" + addr
}

func erruxCases(unreach string) []erruxCase {
	run := func(extra ...string) func(dir, key, srv string) []string {
		return func(dir, key, srv string) []string {
			a := []string{"run", "--step", "build", "--signer-file-key-path", key, "--outfile", filepath.Join(dir, "att.json")}
			out := make([]string, 0, len(a)+len(extra))
			out = append(out, a...)
			for _, x := range extra {
				x = strings.ReplaceAll(x, "$DIR", dir)
				x = strings.ReplaceAll(x, "$SRV", srv)
				x = strings.ReplaceAll(x, "$UNREACH", unreach)
				out = append(out, x)
			}
			return out
		}
	}
	return []erruxCase{
		{name: "bad_flag", args: run("--offline", "--nosuch-flag", "--", "true"), want: exitUsage, needs: []string{"unknown flag"}},
		{name: "missing_step", args: func(dir, key, _ string) []string {
			return []string{"run", "--offline", "--signer-file-key-path", key, "--", "true"}
		}, want: exitUsage, needs: []string{"step"}},
		{name: "no_signer", args: func(dir, _, _ string) []string {
			return []string{"run", "--offline", "--step", "build", "--outfile", filepath.Join(dir, "att.json"), "--", "true"}
		}, want: exitConfig, needs: []string{"signer-file-key-path", "cilock login"}},
		{name: "key_file_missing", args: func(dir, _, _ string) []string {
			return []string{"run", "--offline", "--step", "build", "--signer-file-key-path", filepath.Join(dir, "nope.pem"), "--", "true"}
		}, want: exitConfig, needs: []string{"nope.pem"}},
		{name: "key_file_garbage", args: func(dir, _, _ string) []string {
			p := filepath.Join(dir, "garbage.pem")
			_ = os.WriteFile(p, []byte("not a key\n"), 0o600)
			return []string{"run", "--offline", "--step", "build", "--signer-file-key-path", p, "--", "true"}
		}, want: exitConfig, needs: []string{"key"}},
		{name: "archivista_unreachable", args: run("--enable-archivista", "--archivista-server", "$UNREACH",
			"--archivista-upload-retries", "0", "--platform-url", "", "--", "true"), want: exitUnavailable, needs: []string{"archivista"}},
		{name: "archivista_credential_rejected", args: func(dir, key, srv string) []string {
			tok := filepath.Join(dir, "token")
			_ = os.WriteFile(tok, []byte("eyJhbGciOiJub25lIn0.eyJleHAiOjF9.\n"), 0o600) // exp: 1970
			return run("--enable-archivista", "--archivista-server", "$SRV", "--archivista-token-path", tok,
				"--archivista-upload-retries", "0", "--platform-url", "", "--", "true")(dir, key, srv)
		}, want: exitNoPerm, needs: []string{"401"}},
		{name: "platform_unreachable", args: run("--platform-url", "$UNREACH", "--", "true"), want: exitUnavailable, needs: []string{"timestamp authority", "--offline"}},
		{name: "outfile_dir_missing", args: func(dir, key, _ string) []string {
			return []string{"run", "--offline", "--step", "build", "--signer-file-key-path", key, "--outfile",
				filepath.Join(dir, "no", "such", "dir", "att.json"), "--", "true"}
		}, want: exitCantCreat, needs: []string{"no/such/dir"}},
		// an outfile that already exists is refused before the build runs (cilock never overwrites evidence). A full
		// disk needs root to stage in a test; its ENOSPC -> 74 mapping is pinned in TestExitCodeFor.
		{name: "outfile_exists", args: func(dir, key, _ string) []string {
			p := filepath.Join(dir, "taken.json")
			_ = os.WriteFile(p, []byte("{}"), 0o600)
			return []string{"run", "--offline", "--step", "build", "--signer-file-key-path", key, "--outfile", p, "--", "true"}
		}, want: exitCantCreat, needs: []string{"--outfile"}},
		{name: "command_not_found", args: run("--offline", "--", filepath.Join("/nonexistent", "qaux-no-such-tool")),
			want: exitNoInput, needs: []string{"qaux-no-such-tool"}},
		// the wrapped command's own exit code is passed through (a CI step fails the way the build did)
		{name: "build_exit_nonzero", args: run("--offline", "--", "sh", "-c", "exit 3"), want: 3, needs: []string{"exit"}},
		{name: "build_exit_two", args: run("--offline", "--", "sh", "-c", "exit 2"), want: 2, needs: []string{"exit"}},
		// and under the tracer too: a traced build's code is passed through, never cilock's own failure code
		{name: "traced_build_exit_nonzero", goos: "linux", args: run("--offline", "--trace", "--", "sh", "-c", "exit 3"), want: 3,
			needs: []string{"exit"}},
		// a build failure and a cilock failure in one run: the build's code wins
		{name: "build_fails_and_upload_fails", args: run("--enable-archivista", "--archivista-server", "$UNREACH",
			"--archivista-upload-retries", "0", "--platform-url", "", "--", "sh", "-c", "exit 1"), want: 1, needs: []string{"exit"}},
		{name: "attestation_over_cap", args: run("--offline", "--max-attestation-bytes", "200", "--", "true"),
			want: exitDataErr, needs: []string{"bytes"}},
		{name: "trace_without_privilege", goos: "linux", args: run("--offline", "--trace", "--", "true"), want: exitFailure,
			needs: []string{"trace"}},
	}
}

func TestErrUXCorpus(t *testing.T) {
	probe := os.Getenv("QAUX_ERRUX_PROBE") == "1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"token expired"}`))
	}))
	defer srv.Close()
	unreach := unreachable(t)
	for _, tc := range erruxCases(unreach) {
		t.Run(tc.name, func(t *testing.T) {
			if tc.goos != "" && tc.goos != runtime.GOOS {
				t.Skipf("%s only", tc.goos)
			}
			if tc.name == "trace_without_privilege" && os.Geteuid() == 0 {
				t.Skip("root can trace")
			}
			dir := t.TempDir()
			t.Chdir(dir)          // outside any git worktree: the git attestor's subdirectory refusal is not the failure under test
			t.Setenv("HOME", dir) // no enrolled agent, no saved login, no update check state
			t.Setenv("XDG_CONFIG_HOME", dir)
			t.Setenv("CILOCK_NO_UPDATE_CHECK", "1")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			key := generateTestKey(t, dir)
			stdout, stderr, err := executeCmdOutput(tc.args(dir, key, srv.URL)...)
			if tc.name == "trace_without_privilege" && tracedRun(t, filepath.Join(dir, "att.json")) {
				// ptrace of one's own child needs no privilege on most kernels, so the mode exists only where
				// both eBPF and ptrace are denied (a container without CAP_SYS_PTRACE, yama ptrace_scope=3).
				t.Skip("this host traces without privilege")
			}
			if tc.name == "traced_build_exit_nonzero" && !tracedRun(t, filepath.Join(dir, "att.json")) {
				t.Skip("this host cannot trace, so no traced build ran (trace_without_privilege covers it)")
			}
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			code := exitCodeFor(err)
			var problems []string
			if err == nil {
				problems = append(problems, "no error")
			}
			if code != tc.want {
				problems = append(problems, "exit code")
			}
			all := msg + "\n" + stderr + "\n" + stdout
			if rawLeak.MatchString(all) {
				problems = append(problems, "raw leak: "+rawLeak.FindString(all))
			}
			if err != nil && !nextStep.MatchString(msg) {
				problems = append(problems, "no next step")
			}
			for _, n := range tc.needs {
				if !strings.Contains(strings.ToLower(msg), n) {
					problems = append(problems, "does not say "+n)
				}
			}
			if probe {
				b, _ := json.Marshal(map[string]any{"case": tc.name, "code": code, "want": tc.want, "msg": msg,
					"stderr": tail(stderr, 600), "problems": problems})
				t.Log("ERRUX " + string(b))
				return
			}
			if len(problems) > 0 {
				t.Errorf("%s: %v\nexit %d (want %d)\nmessage:\n%s\nstderr:\n%s", tc.name, problems, code, tc.want, msg, tail(stderr, 600))
			}
		})
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "..." + s[len(s)-n:]
}
