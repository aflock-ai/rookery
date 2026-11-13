// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package seccompnotify

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// start runs cmd under the recorder, skipping where seccomp notify is unavailable.
func start(t *testing.T, cmd *exec.Cmd) *Session {
	t.Helper()
	s, err := Start(cmd)
	if errors.Is(err, ErrUnsupported) {
		t.Skipf("seccomp user notification unavailable: %v", err)
	}
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return s
}

func record(t *testing.T, cmd *exec.Cmd) (*Session, error) {
	s := start(t, cmd)
	return s, s.Wait()
}

func tempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Setting the variable on an ordinary invocation must not make a shim.
func TestShimEnvAloneDoesNotMakeAShim(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), shimEnv+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("binary with %s=1 and a normal argv[0] did not run normally: %v\n%s", shimEnv, err, out)
	}
}

// With nil Env and a Dir, exec.Cmd fixes PWD; Start must keep that.
func TestDirKeepsPWDInSync(t *testing.T) {
	dir := tempDir(t)
	var out bytes.Buffer
	cmd := exec.Command("env")
	cmd.Dir, cmd.Stdout = dir, &out
	s, err := record(t, cmd)
	if err != nil || s.Gaps()[GapSurvivors] != 0 || !strings.Contains("\n"+out.String(), "\nPWD="+dir+"\n") {
		t.Fatalf("PWD not %s (err=%v gaps=%v):\n%s", dir, err, s.Gaps(), &out)
	}
}

// A process left behind keeps the filter: it must work on and be reported.
func TestBackgroundProcessKeepsWorkingAndIsReported(t *testing.T) {
	dir := tempDir(t)
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	_ = os.WriteFile(in, []byte("late"), 0o644)
	s, err := record(t, exec.Command("sh", "-c", "(sleep 1; cat "+in+" > "+out+") >/dev/null 2>&1 &"))
	if err != nil || s.Gaps()[GapSurvivors] == 0 {
		t.Fatalf("want the survivor reported, err=%v gaps=%v", err, s.Gaps())
	}
	for i := 0; i < 100 && !fileIs(out, "late"); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !fileIs(out, "late") {
		t.Fatal("background process lost its file access after Wait")
	}
}

func fileIs(p, want string) bool { b, _ := os.ReadFile(p); return string(b) == want }

// busyLoop spins on cat until stop appears. It also ends when dir is gone or
// after busyLoopCap turns: the survivor is meant to outlive the shell, so a
// test binary that is killed (a cancelled merge group) never runs t.Cleanup
// and, with only the stop file as its exit, the loop spun for days on the
// fleet hosts (about 8 cores across hz-03, hz-04 and x86-2, 2026-11-13).
func busyLoop(dir, stop string) string {
	return "i=0; while [ -d " + dir + " ] && [ ! -e " + stop + " ] && [ $i -lt " + strconv.Itoa(busyLoopCap) + " ]; do cat /dev/null; i=$((i+1)); done"
}

const busyLoopCap = 100000

func TestBusyLoopEndsWhenItsDirectoryIsGone(t *testing.T) {
	dir := tempDir(t)
	cmd := exec.Command("sh", "-c", busyLoop(dir, filepath.Join(dir, "stop")))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	time.Sleep(200 * time.Millisecond)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("the busy loop outlived its directory")
	}
}

// A busy survivor holding stdout must not hold Wait (pipe copy, queue drain).
func TestBusySurvivorHoldingStdoutDoesNotHoldWait(t *testing.T) {
	dir := t.TempDir()
	stop := filepath.Join(dir, "stop")
	t.Cleanup(func() { _ = os.WriteFile(stop, nil, 0o644) })
	cmd := exec.Command("sh", "-c", "("+busyLoop(dir, stop)+") &")
	cmd.Stdout = &bytes.Buffer{}
	t0 := time.Now()
	if s, err := record(t, cmd); err != nil || time.Since(t0) > 6*time.Second || s.Gaps()[GapSurvivors] == 0 {
		t.Fatalf("err=%v after %v, gaps=%v", err, time.Since(t0), s.Gaps())
	}
}

func TestReaderFailureIsAGap(t *testing.T) {
	s := start(t, exec.Command("sleep", "1"))
	_ = unix.Close(s.fd) // the reader now polls a bad descriptor
	if _ = s.Wait(); s.Gaps()[GapCollectorFailed] == 0 {
		t.Fatalf("a dead reader left no gap: %v", s.Gaps())
	}
}

func has(evs []Event, kind, path string, write bool) bool {
	for _, e := range evs {
		if e.Kind == kind && e.Path == path && e.Write == write {
			return true
		}
	}
	return false
}

func TestRecordsReadAndWriteOpens(t *testing.T) {
	dir := tempDir(t)
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	if err := os.WriteFile(in, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := record(t, exec.Command("sh", "-c", "cat "+in+" > "+out))
	if err != nil {
		t.Fatalf("sh failed: %v", err)
	}
	if !has(s.Events(), "open", in, false) || !has(s.Events(), "open", out, true) {
		t.Fatalf("want a read open of %s and a write open of %s, got %+v", in, out, s.Events())
	}
}

func TestRelativePathResolvesAgainstTheCommandsDirectory(t *testing.T) {
	dir := tempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "rel.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("cat", "rel.txt")
	cmd.Dir = dir
	s, err := record(t, cmd)
	if err != nil || !has(s.Events(), "open", filepath.Join(dir, "rel.txt"), false) {
		t.Fatalf("relative open not resolved to %s (err=%v): %v", dir, err, s.Events())
	}
}

// A probe of an absent path is the point of the recorder: the cache key must
// change when that path later appears. The notification is entry-only, so the
// record exists whether or not the path does.
func TestRecordsAProbeOfAMissingPath(t *testing.T) {
	missing := filepath.Join(tempDir(t), "not-there")
	s, err := record(t, exec.Command("cat", missing))
	if err == nil {
		t.Fatal("cat of a missing file succeeded")
	}
	if !has(s.Events(), "open", missing, false) {
		t.Fatalf("probe of a missing path not recorded: %v", s.Events())
	}
}

func TestExecIsRecorded(t *testing.T) {
	bin, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true binary")
	}
	bin, _ = filepath.EvalSymlinks(bin)
	s, rerr := record(t, exec.Command(bin))
	if rerr != nil {
		t.Fatal(rerr)
	}
	for _, e := range s.Events() {
		if e.Kind == "exec" && e.Path == bin {
			return
		}
	}
	t.Fatalf("no exec event for %s: %v", bin, s.Events())
}

// A tracee killed while the recorder holds its notification must not hang Wait.
func TestTraceeDeathDoesNotHangWait(t *testing.T) {
	s := start(t, exec.Command("sh", "-c", "kill -9 $$")) // start may Skip, so not in the goroutine
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a SIGKILLed shell reported success")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Wait hung after the tracee died")
	}
}

func TestStartRefusesBadCommands(t *testing.T) {
	withFiles := exec.Command("true")
	withFiles.ExtraFiles = []*os.File{os.Stdin}
	for name, cmd := range map[string]*exec.Cmd{
		"missing command": exec.Command("sn-no-such-command-anywhere"),
		"ExtraFiles":      withFiles,
	} {
		if _, err := Start(cmd); err == nil {
			t.Errorf("%s: Start accepted it", name)
		}
	}
}

// The shim hands the listener over a socket with a receive timeout, which a signal
// interrupts instead of restarting; a signal-heavy parent must still get the listener.
func TestRecvListenerSurvivesSignals(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pair[0]) }()
	tid := make(chan int, 1)
	got := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		tid <- unix.Gettid()
		fd, err := recvListener(pair[0], 15*time.Second)
		if err == nil {
			_ = unix.Close(fd)
		}
		got <- err
	}()
	target := <-tid
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				_ = unix.Tgkill(os.Getpid(), target, unix.SIGURG)
				time.Sleep(time.Millisecond)
			}
		}
	}()
	time.Sleep(100 * time.Millisecond)
	if err := unix.Sendmsg(pair[1], []byte{0}, unix.UnixRights(0), nil, 0); err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(pair[1])
	if err := <-got; err != nil {
		t.Fatalf("recvListener under signals: %v", err)
	}
}

// Where a listener already exists (a container runtime's, or this very test's),
// seccomp refuses a second with EBUSY: Start must say unsupported, and a test
// that starts a session must skip, not hang. Run the hang-prone test inside a session.
func TestNestedStartSkipsRatherThanHangs(t *testing.T) {
	inner := exec.Command(os.Args[0], "-test.run=^TestTraceeDeathDoesNotHangWait$", "-test.v")
	var out bytes.Buffer
	inner.Stdout = &out
	outer := start(t, inner)
	done := make(chan error, 1)
	go func() { done <- outer.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("inner test failed: %v\n%s", err, &out)
		}
		if !strings.Contains(out.String(), "--- SKIP: TestTraceeDeathDoesNotHangWait") {
			t.Fatalf("the inner test should skip under a session, got:\n%s", &out)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the inner test hung instead of skipping")
	}
}

// An interruption just before the deadline must not buy a whole new timeout.
func TestRecvListenerStaysWithinItsBudgetUnderSignals(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pair[0]); _ = unix.Close(pair[1]) }()
	tid := make(chan int, 1)
	took := make(chan time.Duration, 1)
	go func() {
		runtime.LockOSThread()
		tid <- unix.Gettid()
		begin := time.Now()
		_, _ = recvListener(pair[0], 300*time.Millisecond)
		took <- time.Since(begin)
	}()
	target := <-tid
	time.Sleep(250 * time.Millisecond) // one interruption just before the deadline
	_ = unix.Tgkill(os.Getpid(), target, unix.SIGURG)
	if d := <-took; d < 300*time.Millisecond || d > 450*time.Millisecond {
		t.Fatalf("a 300ms handshake budget took %v under signals", d)
	}
}
