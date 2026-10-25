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

//go:build darwin

// jade:ring local

package sbcheck

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// testProfile is shaped like the box's (nodeunit.SeatbeltProfile): no IP,
// one unix path allowed, one file denied.
const testProfile = `(version 1)
(allow default)
(deny network*)
(allow network-outbound (remote unix-socket (path-literal "/private/tmp/sbcheck-go/sign.sock")))
(deny file-read* file-write* (literal "/private/etc/hosts"))
`

// sandboxed starts a process under testProfile and returns its pid once the
// profile is on (it prints only after sandbox-exec applied it and exec'd).
func sandboxed(t *testing.T) int {
	t.Helper()
	c := exec.Command("/usr/bin/sandbox-exec", "-p", testProfile, "/bin/sh", "-c", "echo on; exec /bin/sleep 30")
	out, err := c.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, c.Start())
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "on\n", line)
	return c.Process.Pid
}

func results(r Reading) []int {
	out := make([]int, 0, len(r.Answers))
	for _, a := range r.Answers {
		out = append(out, a.Result)
	}
	return out
}

func arm64(t *testing.T) {
	t.Helper()
	if runtime.GOARCH != "arm64" {
		t.Skip("the reader is arm64 only: an Intel Mac node reads no sandbox")
	}
}

// The node runs the pinned reader and gets one answer per check, in order,
// for the pid it named: a sandboxed pid answers 1 for "is sandboxed", 0 for
// its one allowed unix path (the control) and 1 for IP; an unsandboxed one 0.
func TestReadAnswersForTheNamedPid(t *testing.T) {
	arm64(t)
	// The allowed unix path must exist: a check on a missing path answers 1
	// whatever the profile says (M2).
	require.NoError(t, os.MkdirAll("/private/tmp/sbcheck-go", 0o700))
	_ = os.Remove("/private/tmp/sbcheck-go/sign.sock")
	ln, err := net.Listen("unix", "/private/tmp/sbcheck-go/sign.sock")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	pid := sandboxed(t)
	checks := []string{"-", "network-outbound=/private/tmp/sbcheck-go/sign.sock", "network-outbound", "file-read-data=/private/etc/hosts"}
	r, err := Read(context.Background(), pid, checks)
	require.NoError(t, err)
	require.Equal(t, pid, r.PID)
	require.Equal(t, []int{1, 0, 1, 1}, results(r))
	require.Equal(t, Answer{Operation: "network-outbound", Path: "/private/tmp/sbcheck-go/sign.sock"}, Answer{Operation: r.Answers[1].Operation, Path: r.Answers[1].Path})

	r, err = Read(context.Background(), os.Getpid(), []string{"-"})
	require.NoError(t, err)
	require.Equal(t, []int{0}, results(r), "this test is not sandboxed")
}

// A reader that is not the pin is killed before it answers: the check is on
// the running process, whatever the written file was.
func TestReadRefusesAReaderThatIsNotThePin(t *testing.T) {
	arm64(t)
	_, err := read(context.Background(), Reader, strings.Repeat("0", 40), os.Getpid(), []string{"-"})
	require.ErrorContains(t, err, "not the pinned reader")
	_, err = Read(context.Background(), os.Getpid(), nil)
	require.Error(t, err, "a reading with no check reads nothing")
	_, err = Read(context.Background(), os.Getpid(), []string{"Not An Op"})
	require.Error(t, err, "the reader refuses a malformed check, so there is no reading")
}

// The answers must be the checks asked, in order, for the pid asked.
func TestParseRefusesAnswersForSomethingElse(t *testing.T) {
	ok := `{"nonce":"n","pid":7,"answers":[{"operation":"-","result":1,"errno":0},{"operation":"file-read-data","path":"/a","result":1,"errno":0}]}` + "\n"
	checks := []string{"-", "file-read-data=/a"}
	r, err := parse([]byte(ok), 7, checks)
	require.NoError(t, err)
	require.Equal(t, []int{1, 1}, results(r))
	for name, out := range map[string]string{
		"another pid":     strings.Replace(ok, `"pid":7`, `"pid":8`, 1),
		"another path":    strings.Replace(ok, `"/a"`, `"/b"`, 1),
		"one answer":      `{"nonce":"n","pid":7,"answers":[{"operation":"-","result":1,"errno":0}]}` + "\n",
		"an extra member": strings.Replace(ok, `"pid":7`, `"pid":7,"x":1`, 1),
		"two lines":       ok + ok,
		"not json":        "nope\n",
		"a forged object before the reader's, on one line": strings.TrimSuffix(ok, "\n") + ok,
	} {
		_, err := parse([]byte(out), 7, checks)
		require.Error(t, err, name)
	}
}

// A same-uid swap at the path can write a forged reading, then exec the
// genuine reader, which passes the live pin (Codex on #15551). Bytes on the
// output before go, or another holder of the pipe, refuse the reading.
func TestReadRefusesOutputTheReaderDidNotWrite(t *testing.T) {
	arm64(t)
	real := filepath.Join(t.TempDir(), "reader")
	require.NoError(t, os.WriteFile(real, Reader, 0o500))
	forged := `{"nonce":"00000000000000000000000000000000","pid":` + strconv.Itoa(os.Getpid()) + `,"answers":[{"operation":"-","result":1,"errno":0}]}`
	// Admit the child only once it runs the genuine reader, so each case
	// reaches the output checks rather than the pin.
	admitPoll = 5 * time.Second
	t.Cleanup(func() { admitPoll = 0 })
	for name, c := range map[string]struct{ script, why string }{
		"a prefix, then the genuine reader": {"printf '%s' '" + forged + "'\nexec " + real + ` "$@"`, "before go"},
		"a child that outlives the reader":  {"(/bin/sleep 5) &\nexec " + real + ` "$@"`, "held open by another process"},
		// Codex round 2: the reader's own output goes nowhere and a forked
		// helper writes the forgery after go. It cannot echo a nonce it
		// never read, and reading it would starve the reader.
		"a helper forging after go, the reader muted": {"( /bin/sleep 0.3; printf '%s\\n' '" + forged + "' ) &\nexec " + real + ` "$@" >/dev/null`, "nonce"},
	} {
		_, err := read(context.Background(), []byte("#!/bin/sh\n"+c.script+"\n"), ReaderCDHash, os.Getpid(), []string{"-"})
		require.ErrorContains(t, err, c.why, name)
	}
}

func TestQuietAndDrain(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer r.Close()
	n, err := quiet(r)
	require.NoError(t, err)
	require.Zero(t, n)
	_, _ = w.Write([]byte("x\n"))
	n, _ = quiet(r)
	require.Equal(t, 1, n, "a byte already there")
	require.NoError(t, r.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, err = drain(r, 64)
	require.ErrorContains(t, err, "held open", "the writer is still open")
	_, _ = w.Write([]byte("y"))
	require.NoError(t, w.Close())
	require.NoError(t, r.SetReadDeadline(time.Now().Add(time.Second)))
	out, err := drain(r, 64)
	require.NoError(t, err)
	require.Equal(t, "y", string(out))
}

// A reading longer than a pipe's buffer (64 checks on long paths) must not
// deadlock: the node reads while the reader writes.
func TestReadTakesAReadingLongerThanThePipe(t *testing.T) {
	arm64(t)
	checks := make([]string, 64)
	for i := range checks {
		checks[i] = "file-read-data=/" + strings.Repeat("p", 1000)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r, err := Read(ctx, os.Getpid(), checks)
	require.NoError(t, err)
	require.Len(t, r.Answers, 64)
}

// A reader that writes past the bound while it runs is killed and reaped,
// not waited on: once drain stops reading, a writer blocked on a full pipe
// would never exit, and an uncancelled context would hang Read (Codex
// round 4 on #15551).
func TestRunKillsAReaderThatOverflows(t *testing.T) {
	outR, outW, err := os.Pipe()
	require.NoError(t, err)
	defer outR.Close()
	cmd := exec.Command("/bin/sh", "-c", "read -r _; exec /usr/bin/yes")
	cmd.Stdout = outW
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	_ = outW.Close()
	done := make(chan error, 1)
	go func() { _, err := run(cmd, stdin, outR, strings.Repeat("0", 32)); done <- err }()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "exceeds its bound")
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("run waited on a reader blocked writing past the bound")
	}
	require.NotNil(t, cmd.ProcessState, "the reader is reaped")
}

// Every check fits the reader's input bounds, so the output bound holds:
// at most 64 checks, each path at most PATH_MAX bytes.
func TestReadRefusesChecksPastTheBound(t *testing.T) {
	for name, checks := range map[string][]string{
		"65 checks":       make([]string, 65),
		"a path too long": {"file-read-data=/" + strings.Repeat("p", 1024)},
		"an empty check":  {""},
	} {
		_, err := Read(context.Background(), os.Getpid(), checks)
		require.Error(t, err, name)
	}
}

// The trust boundary of section 13.4 rests on this: only the node uid (and
// root) can write where the reader is staged, so no other uid can put code
// at the path before admit.
func TestStageIsWritableOnlyByThisUID(t *testing.T) {
	dir, exe, err := stage([]byte("x"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.Equal(t, dir, filepath.Dir(exe))
	for path, want := range map[string]os.FileMode{dir: 0o700, exe: 0o500} {
		fi, err := os.Lstat(path)
		require.NoError(t, err)
		require.Equal(t, want, fi.Mode().Perm(), path)
		st, ok := fi.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		require.Equal(t, uint32(os.Geteuid()), st.Uid, path)
	}
}
