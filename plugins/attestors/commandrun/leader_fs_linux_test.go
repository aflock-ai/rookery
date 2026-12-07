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

//go:build linux

// #14020: /proc/<pid>/cwd, /proc/self and /proc/<pid>/root are the
// thread-group leader's. When enterBuildMountNS runs on the leader (m0), the
// leader gets an fs_struct of its own (CLONE_NEWNS implies CLONE_FS), and when
// the locked test goroutine ends, the runtime parks m0 for good instead of
// exiting it. From then on a t.Chdir moves every thread except the leader. A
// test that resolves against this process's cwd then reads a directory it
// never chose. Such tests resolve against a stand-in tracee whose cwd they set,
// or against a dirfd, and the thread case runs in a fresh child.

package commandrun

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// leaderOwnFSEnv gives this test binary's leader an fs_struct of its
	// own before any test runs and keeps the main goroutine on it: the
	// state a wedged m0 leaves, made deterministic.
	leaderOwnFSEnv = "COMMANDRUN_TEST_LEADER_OWN_FS"
	// threadCwdEnv ("leaderDir:threadDir") makes the child chdir its
	// leader to leaderDir, give another thread its own fs in threadDir,
	// and print what that thread resolves /proc/self/cwd/a and
	// /proc/thread-self/cwd/a to.
	threadCwdEnv = "COMMANDRUN_TEST_THREAD_CWD"
	// leaderOwnMountNSEnv moves this test binary's leader into a private
	// mount namespace of its own before any test runs and keeps the main
	// goroutine on it: the state a test that unshares CLONE_NEWNS on a
	// goroutine that landed on the leader leaves (Go never ends the leader,
	// so it stays there). Mount ids in that namespace are copies with ids
	// of their own, so the leader's /proc mountinfo names none of the
	// mounts the test's other threads open files through.
	leaderOwnMountNSEnv = "COMMANDRUN_TEST_LEADER_OWN_MNTNS"
)

// leaderHasOwnFS is set in a child started with leaderOwnFSEnv, and
// leaderHasOwnMountNS in one started with leaderOwnMountNSEnv.
var leaderHasOwnFS, leaderHasOwnMountNS bool

func init() {
	// init runs on the leader with the main goroutine locked to it, so a
	// goroutine started here lands on another thread.
	if dirs := os.Getenv(threadCwdEnv); dirs != "" {
		leaderDir, threadDir, _ := strings.Cut(dirs, string(filepath.ListSeparator))
		os.Exit(printThreadCwdReadings(leaderDir, threadDir))
	}
	if os.Getenv(leaderOwnMountNSEnv) != "" {
		runtime.LockOSThread() // the main goroutine never leaves the leader
		if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
			fmt.Println("unshare mntns:", err)
			os.Exit(8)
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			fmt.Println("unshare mntns: make private:", err)
			os.Exit(8)
		}
		_ = os.Unsetenv(leaderOwnMountNSEnv)
		leaderHasOwnMountNS = true
		return
	}
	if os.Getenv(leaderOwnFSEnv) == "" {
		return
	}
	runtime.LockOSThread() // the main goroutine never leaves the leader
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		fmt.Println("unshare fs:", err)
		os.Exit(8)
	}
	_ = os.Unsetenv(leaderOwnFSEnv) // children start whole
	leaderHasOwnFS = true
}

func printThreadCwdReadings(leaderDir, threadDir string) int {
	if err := unix.Chdir(leaderDir); err != nil {
		fmt.Println("skip: chdir leader:", err)
		return 0
	}
	out := make(chan string, 1)
	go func() {
		// Never unlocked: the thread's fs is its own, so it exits with
		// the goroutine.
		runtime.LockOSThread()
		tid := unix.Gettid()
		if tid == unix.Getpid() {
			out <- "error: the goroutine ran on the leader"
			return
		}
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			out <- "skip: unshare fs: " + err.Error()
			return
		}
		if err := unix.Chdir(threadDir); err != nil {
			out <- "skip: chdir thread: " + err.Error()
			return
		}
		a, _ := resolveAtPath(tid, unix.AT_FDCWD, "/proc/self/cwd/a", false)
		b, _ := resolveAtPath(tid, unix.AT_FDCWD, "/proc/thread-self/cwd/a", false)
		out <- fmt.Sprintf("thread %q %q", a, b)
	}()
	fmt.Println(<-out)
	return 0
}

// waitScript keeps a stand-in tracee alive, in its directory, until the test
// ends. Joined by && throughout: after "setup && ", a failed setup ends the
// stand-in instead of leaving it on a read (TestAStandInWhoseSetupFailsExits).
const waitScript = `echo ready && read -r x`

// standInDeadline bounds each line a stand-in tracee owes the test, and its
// reap once killed. A stand-in that opens a file on a test FUSE mount waits
// on the mount's listener, and before this bound a stand-in that never
// printed held a kernel-matrix cell until go test's 15-minute alarm (run
// 47781331359).
const standInDeadline = 30 * time.Second

// standInTracee starts sh -c script in dir as the process whose cwd,
// descriptors and root a resolution reads. The script prints a line once set
// up and one after each line it reads; step sends a line and waits for the
// next. Each wait fails the test at standInDeadline, naming where the
// stand-in waits. The process is killed when the test ends.
func standInTracee(t *testing.T, dir, script string, args ...string) (pid int, step func()) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"-c", script, "sh"}, args...)...) //nolint:gosec // a test fixture
	cmd.Dir = dir
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start a stand-in tracee: %v", err)
	}
	pid = cmd.Process.Pid
	// A stand-in stuck in a FUSE request may not die until the mount's
	// cleanup (registered before this one, so run after it) aborts the
	// connection: the reap is bounded here and finishes in the background.
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		reaped := make(chan struct{})
		go func() { _ = cmd.Wait(); close(reaped) }()
		select {
		case <-reaped:
		case <-time.After(standInDeadline):
			t.Errorf("stand-in tracee %d in %s not reaped %s after SIGKILL (%s)", pid, dir, standInDeadline, standInState(pid))
		}
	})
	r := bufio.NewReader(stdout)
	lines := make(chan error, 1)
	next := func(after string) {
		t.Helper()
		go func() { _, err := r.ReadString('\n'); lines <- err }()
		select {
		case err := <-lines:
			if err != nil {
				t.Fatalf("stand-in tracee %d in %s stopped %s: %v", pid, dir, after, err)
			}
		case <-time.After(standInDeadline):
			t.Fatalf("stand-in tracee %d in %s printed no line %s within %s (%s)", pid, dir, after, standInDeadline, standInState(pid))
		}
	}
	next("after starting")
	return pid, func() {
		t.Helper()
		if _, err := io.WriteString(stdin, "\n"); err != nil {
			t.Fatalf("stand-in tracee: %v", err)
		}
		next("after a step")
	}
}

// A stand-in whose setup fails ("setup && "+waitScript) must exit at once,
// so the test reads end of file and fails naming it. When waitScript ran its
// read after a failed setup, the stand-in waited on stdin for a line the
// test never sends, while the test waited for "ready": the substituted
// fdinfo test's bind mount, refused by the kernel, held four kernel-matrix
// cells until go test's 15-minute alarm (run 47781331359).
func TestAStandInWhoseSetupFailsExits(t *testing.T) {
	script := "false && " + waitScript
	cmd := exec.Command("sh", "-c", script)
	var out strings.Builder
	cmd.Stdout = &out
	stdin, err := cmd.StdinPipe() // held open: a read waits, never sees end of file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close() }()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		// It exits as its setup did, having printed nothing the test
		// could take for "ready".
		if code := cmd.ProcessState.ExitCode(); code != 1 || out.Len() != 0 {
			t.Fatalf("sh -c %q exited %d (%v) printing %q: want status 1 and nothing printed", script, code, err, out.String())
		}
	case <-time.After(standInDeadline):
		_ = cmd.Process.Kill()
		<-exited
		t.Fatalf("sh -c %q was still running %s after its setup failed: it waits on stdin, and the test on its stdout", script, standInDeadline)
	}
}

// standInState names where a stand-in tracee waits: its state and kernel
// wait channel, read from /proc.
func standInState(pid int) string {
	state := "state unread"
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil { //nolint:gosec // G304: a /proc status file
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "State:"); ok {
				state = "state " + strings.TrimSpace(v)
			}
		}
	}
	wchan := "unread"
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/wchan", pid)); err == nil { //nolint:gosec // G304: a /proc file
		wchan = string(b)
	}
	return state + ", wchan " + wchan
}

// The harness check: in the child, a t.Chdir must NOT reach the leader, or
// the tests run there prove nothing.
func TestTheLeaderOwnFSHarnessDetachesTheLeader(t *testing.T) {
	if !leaderHasOwnFS {
		t.Skip("runs in the child TestCwdReadingTestsHoldWhenTheLeaderHasItsOwnFS starts")
	}
	dir := realTempDir(t)
	t.Chdir(dir)
	if link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", os.Getpid())); err != nil || link == dir {
		t.Fatalf("the leader's cwd is %q (%v) after t.Chdir(%s): it still shares the test's fs", link, err, dir)
	}
}

// leaderStateTests are the tests that read a cwd, /proc/self or a root
// through /proc. Each must hold whatever state an earlier test left this
// process's leader in.
var leaderStateTests = []string{
	"TestTheLeaderOwnFSHarnessDetachesTheLeader",
	"TestResolveAtPathWalksTheParentForTheTracee",
	"TestResolveAtPathSelfIsTheProcessNotTheThread",
	"TestResolveAtPathAllowsFortyLinksInThePathname",
	"TestPtraceNameResolvedThroughALinkAtEntryIsCounted",
	"TestOpenNameReturnsTheNameItValidated",
	"TestResolveAtPathReportsAnUnreadableBase",
	"TestRelativeExecNameIsWalkedNotCleaned",
}

func TestCwdReadingTestsHoldWhenTheLeaderHasItsOwnFS(t *testing.T) {
	if leaderHasOwnFS {
		t.Skip("the child runs only leaderStateTests")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^("+strings.Join(leaderStateTests, "|")+")$", "-test.count=1", "-test.v") //nolint:gosec // this test binary
	cmd.Env = append(os.Environ(), leaderOwnFSEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil && strings.HasPrefix(string(out), "unshare fs:") {
		t.Skipf("cannot give the leader an fs of its own here (seccomp?): %s", out)
	}
	if err != nil {
		t.Fatalf("with the leader on an fs of its own: %v\n%s", err, out)
	}
	for _, name := range leaderStateTests {
		// A test that needs what this host lacks (FUSE) skips in the child
		// as it does here; that is no proof either way, and no failure.
		if strings.Contains(string(out), "--- SKIP: "+name+" ") {
			t.Logf("%s skipped in the child", name)
			continue
		}
		if !strings.Contains(string(out), "--- PASS: "+name+" ") {
			t.Errorf("%s did not pass with the leader on an fs of its own:\n%s", name, out)
		}
	}
}

// The harness check for the mount namespace child: the leader's namespace
// must not be the test's, or the tests run there prove nothing.
func TestTheLeaderOwnMountNSHarnessDetachesTheLeader(t *testing.T) {
	if !leaderHasOwnMountNS {
		t.Skip("runs in the child TestParkTestsHoldWhenTheLeaderIsInAnotherMountNS starts")
	}
	leader, err1 := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", os.Getpid()))
	self, err2 := os.Readlink("/proc/thread-self/ns/mnt")
	if err1 != nil || err2 != nil || leader == self {
		t.Fatalf("the leader's mount namespace is %q (%v), this thread's %q (%v): they must differ", leader, err1, self, err2)
	}
}

// leaderMountNSTests read a file's mount through /proc for a "tracee" that
// is this test process. On main they named the leader as that tracee, and
// failed together whenever an earlier test had left the leader in a private
// mount namespace (ubuntu2604 run 41189846092, ubuntu2204 run 41265242653):
// the leader's mountinfo knows none of the test threads' mounts, so the
// served guard took a file on /var/tmp for a FUSE one and hashed nothing.
var leaderMountNSTests = []string{
	"TestTheLeaderOwnMountNSHarnessDetachesTheLeader",
	"TestParkedOpenHashesThePinnedDescriptorNotTheNumber",
	"TestEarlierOpenWinsWhateverFinishesFirst",
}

func TestParkTestsHoldWhenTheLeaderIsInAnotherMountNS(t *testing.T) {
	if leaderHasOwnMountNS {
		t.Skip("the child runs only leaderMountNSTests")
	}
	if os.Geteuid() != 0 {
		t.Skip("unsharing a mount namespace needs CAP_SYS_ADMIN")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^("+strings.Join(leaderMountNSTests, "|")+")$", "-test.count=1", "-test.v") //nolint:gosec // this test binary
	cmd.Env = append(os.Environ(), leaderOwnMountNSEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil && strings.HasPrefix(string(out), "unshare mntns:") {
		t.Skipf("cannot give the leader a mount namespace of its own here: %s", out)
	}
	if err != nil {
		t.Fatalf("with the leader in another mount namespace: %v\n%s", err, out)
	}
	for _, name := range leaderMountNSTests {
		if !strings.Contains(string(out), "--- PASS: "+name+" ") {
			t.Errorf("%s did not pass with the leader in another mount namespace:\n%s", name, out)
		}
	}
}
