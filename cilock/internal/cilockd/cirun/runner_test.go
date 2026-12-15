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

//go:build unix

package cirun

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/stretchr/testify/require"
)

func TestRunArgsCarriesTheRequestAndTheRequiredAttestors(t *testing.T) {
	job := cilockd.CIJob{Request: cilockd.CIRequest{
		Argv: []string{"go", "test", "./..."}, Step: "unit",
		Attestors: []cilockd.CIAttestor{
			{Name: "sarif", Options: map[string]string{"report-path": "out/r.sarif", "a-first": "1"}},
			{Name: "git"},
		},
	}}
	got := RunArgs(job, "https://platform.example", "/d/collection.json", "run-1")
	want := []string{"run", "--step", "unit", "--platform-url", "https://platform.example", "--outfile", "/d/collection.json",
		"--env-capture-allowlist", "CILOCKD_RUN", "--subjects", "cilockd-run:run-1",
		"-a", "sarif", "-a", "git", "-a", "alps-evidence", "-a", "environment",
		"--attestor-sarif-a-first=1", "--attestor-sarif-report-path=out/r.sarif",
		"--", "go", "test", "./..."}
	require.Equal(t, want, got)

	job.Request.Step, job.Request.Attestors = "", nil
	got = RunArgs(job, "p", "o", "n")
	require.Equal(t, "ci-run", got[2], "a request with no step gets the default collection name")
	require.Equal(t, []string{"--", "go", "test", "./..."}, got[len(got)-4:], "the argv follows -- unchanged")
}

// fakeCilock is a cilock stand-in: it prints its working directory, its
// arguments and its own environment, takes the command's variables from
// CILOCK_COMMAND_ENV as the real one gives them to the command (printing each
// as childenv=), then does what FAKE_MODE says. Its decoder reads only flat
// values with no quote or comma, which is all these tests send.
func fakeCilock(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cilock")
	script := `#!/bin/sh
echo "pwd=$(pwd -P)"
prev=""
for a in "$@"; do echo "arg=$a"; [ "$prev" = "--outfile" ] && out="$a"; prev="$a"; done
env | sed 's/^/env=/'
if [ -n "$CILOCK_COMMAND_ENV" ]; then
  eval "$(printf '%s\n' "$CILOCK_COMMAND_ENV" | tr -d '{}' | tr ',' '\n' | sed -n 's/^"\([A-Z][A-Z0-9_]*\)":"\(.*\)"$/export \1='"'"'\2'"'"'; echo "childenv=\1=\2"/p')"
fi
if [ -n "$FAKE_COLL" ]; then
  if [ -n "$FAKE_LINK" ]; then ln -s "$FAKE_COLL" "$out"; else cat "$FAKE_COLL" > "$out"; fi
fi
echo '{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"sig":"AA=="}]}'
echo '{"payload":"compile failed"}'
case "$FAKE_MODE" in
fail) exit 3 ;;
hang) sleep 60 & echo "child=$!"; wait ;;
helper) "$CIRUN_HELPER_BIN" & wait ;;
spawn) (sleep 60 &  echo "child=$!") ; exit 0 ;;
late) (sleep 1; echo late) & exit 0 ;;
many) i=0; while [ $i -lt 4100 ]; do echo "line $i"; i=$((i+1)); done ;;
rewrite) printf 'swapped' > "$FAKE_TOOL" ;;
relink) ln -sf "$FAKE_OTHER" "$FAKE_TOOL" ;;
remove) rm -f "$FAKE_TOOL" ;;
create) printf made > "$FAKE_TOOL"; chmod 755 "$FAKE_TOOL" ;;
esac
exit "${FAKE_EXIT:-0}"
`
	require.NoError(t, os.WriteFile(p, []byte(script), 0o700)) // #nosec G306 -- a test executable
	return p
}

func runner(t *testing.T) *Runner {
	t.Helper()
	return &Runner{Cilock: fakeCilock(t), Platform: "https://platform.example",
		Profile: map[string]string{"PATH": "relative/bin:/usr/bin:/bin:", "HOME": t.TempDir(), "SECRET_TOKEN": "s3cret"},
		Signer:  func() (string, error) { return testSigner, nil }}
}

func start(t *testing.T, r *Runner, id string, env map[string]string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	job := cilockd.CIJob{RunID: id, Workdir: dir, Commit: testCommit, Request: cilockd.CIRequest{Argv: []string{"make", "test"}, Env: env}}
	require.NoError(t, r.Start(context.Background(), job))
	return dir
}

func wait(t *testing.T, r *Runner, id string) cilockd.CIOutcome {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		o, done, err := r.Poll(context.Background(), id)
		require.NoError(t, err)
		if done {
			return o
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("run %s did not finish", id)
	return cilockd.CIOutcome{}
}

func logHas(o cilockd.CIOutcome, prefix string) (string, bool) {
	for _, l := range o.Log {
		if strings.HasPrefix(l, prefix) {
			return strings.TrimPrefix(l, prefix), true
		}
	}
	return "", false
}

func TestStartRunsInTheCheckoutWithTheBuiltEnvironment(t *testing.T) {
	t.Setenv("CALLER_ONLY", "from the daemon's own process")
	r := runner(t)
	dir := start(t, r, "r1", map[string]string{"CI": "true"})
	o := wait(t, r, "r1")
	require.Equal(t, "exited-0", o.CommandStatus)
	require.NotNil(t, o.ExitCode)
	require.Equal(t, 0, *o.ExitCode)
	require.Equal(t, "not-reported", o.TestsStatus)
	require.Empty(t, o.Evidence, "a run that left no collection offers no evidence")

	pwd, _ := logHas(o, "pwd=")
	require.Equal(t, dir, pwd, "the run's directory is the job's workdir")
	path, _ := logHas(o, "env=PATH=")
	require.Equal(t, "/usr/bin:/bin", path, "relative and empty PATH entries are dropped")
	ci, _ := logHas(o, "childenv=CI=")
	require.Equal(t, "true", ci, "the request's env reaches the measured command")
	_, has := logHas(o, "env=CI=")
	require.False(t, has, "the request's env is not in cilock run's own environment (#25802)")
	carried, _ := logHas(o, "env="+CommandEnvVariable+"=")
	require.JSONEq(t, `{"CI":"true"}`, carried, "it rides to the command in the carrier alone")
	nonce, ok := logHas(o, "env=CILOCKD_RUN=")
	require.True(t, ok && strings.HasPrefix(nonce, "run-") && len(nonce) == 36, "the run carries its nonce: %q", nonce)
	for _, gone := range []string{"env=CALLER_ONLY=", "env=SECRET_TOKEN="} {
		_, has := logHas(o, gone)
		require.False(t, has, "%s reached the run", gone)
	}
	_, has = logHas(o, `{"payloadType`)
	require.False(t, has, "a signed envelope printed to the output is not kept as a log line")
	_, has = logHas(o, `{"payload":"compile failed"}`)
	require.True(t, has, "an ordinary JSON log line with a payload key is kept")
	arg, _ := logHas(o, "arg=cilockd-run:")
	require.Equal(t, nonce, arg, "the run's subject names its own nonce")
}

func TestANonzeroCilockExitIsUnknownNotAFailure(t *testing.T) {
	r := runner(t)
	start(t, r, "r2", map[string]string{"FAKE_MODE": "fail"})
	o := wait(t, r, "r2")
	require.Equal(t, "unknown", o.CommandStatus)
	require.Nil(t, o.ExitCode, "without the signed collection no exit code is claimed")
}

// alive is true for a process that exists and is not a zombie awaiting reap:
// an orphan the runner killed can stay a zombie in a container whose init
// reaps slowly, and that is dead for this test.
func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") // #nosec G304 -- a /proc stat file
	if err != nil {
		return true // no /proc (macOS): kill(0) is all there is
	}
	i := strings.LastIndexByte(string(b), ')')
	return i < 0 || i+2 >= len(b) || b[i+2] != 'Z'
}

func childOf(t *testing.T, o cilockd.CIOutcome) int {
	t.Helper()
	s, ok := logHas(o, "child=")
	require.True(t, ok, "the fake printed no child: %v", o.Log)
	pid, err := strconv.Atoi(s)
	require.NoError(t, err)
	return pid
}

func eventually(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal(msg)
}

func TestATimedOutRunIsKilledWithItsGroup(t *testing.T) {
	old := runDeadline
	runDeadline = 500 * time.Millisecond
	t.Cleanup(func() { runDeadline = old })
	r := runner(t)
	start(t, r, "r3", map[string]string{"FAKE_MODE": "hang"})
	o := wait(t, r, "r3")
	require.Equal(t, "timed-out", o.CommandStatus)
	pid := childOf(t, o)
	eventually(t, func() bool { return !alive(pid) }, "the run's child outlived the deadline")
}

func TestABackgroundChildDoesNotOutliveTheRun(t *testing.T) {
	old := drainDelay
	drainDelay = 200 * time.Millisecond
	t.Cleanup(func() { drainDelay = old })
	r := runner(t)
	start(t, r, "r4", map[string]string{"FAKE_MODE": "spawn"})
	o := wait(t, r, "r4")
	require.Equal(t, "exited-0", o.CommandStatus)
	pid := childOf(t, o)
	eventually(t, func() bool { return !alive(pid) }, "a background child outlived the run")
}

// A run that exits in time is not timed out because a background child held
// its output past the deadline.
func TestADrainPastTheDeadlineIsNotATimeout(t *testing.T) {
	oldD, oldW := runDeadline, drainDelay
	runDeadline, drainDelay = 300*time.Millisecond, 2*time.Second
	t.Cleanup(func() { runDeadline, drainDelay = oldD, oldW })
	r := runner(t)
	start(t, r, "r6", map[string]string{"FAKE_MODE": "late"})
	o := wait(t, r, "r6")
	require.Equal(t, "exited-0", o.CommandStatus)
}

func TestTheLogIsBounded(t *testing.T) {
	r := runner(t)
	start(t, r, "r5", map[string]string{"FAKE_MODE": "many"})
	o := wait(t, r, "r5")
	require.Len(t, o.Log, maxKeptLines)
	require.Greater(t, o.TotalLines, maxKeptLines)
	require.True(t, o.Clipped)
	require.Equal(t, "line 4099", o.Log[len(o.Log)-1], "the last lines are the ones kept")
}

func TestPollAndStartRefusals(t *testing.T) {
	r := runner(t)
	_, _, err := r.Poll(context.Background(), "never-started")
	require.ErrorIs(t, err, cilockd.ErrCIRunLost)
	require.ErrorIs(t, (&Runner{}).Start(context.Background(), cilockd.CIJob{RunID: "x"}), errNoCilock)
	require.ErrorIs(t, (&Runner{Cilock: "./bin/cilock"}).Start(context.Background(), cilockd.CIJob{RunID: "x"}), errNoCilock, "a relative cilock is found from the checkout")
	bad := cilockd.CIJob{RunID: "y", Workdir: t.TempDir(), Request: cilockd.CIRequest{Argv: []string{"x"}, Env: map[string]string{"PATH": "/evil"}}}
	require.Error(t, r.Start(context.Background(), bad), "a request env CIStepEnv refuses starts no run")
}
