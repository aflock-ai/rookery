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

package fanotify

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// #15879, related gap: the build-scope gate reads the opener's pgid by number
// when the event is handled. Once the build's whole group is gone, a process
// handed the build's pgid number that calls setsid() leads a group with that
// number, and its close-writes passed the gate as the build's. The leader
// here is the build; after it is reaped a process outside the build gets its
// exact pid (ns_last_pid set back) and makes itself a session and group
// leader. Its close-write must be foreign. A member's close-write while the
// leader lives is the control: the gate still admits the build.
func TestCloseWriteFromAGroupThatReusesTheBuildsPgidIsForeign(t *testing.T) {
	if _, err := os.Stat("/proc/sys/kernel/ns_last_pid"); err != nil {
		t.Skip("no /proc/sys/kernel/ns_last_pid")
	}
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	leader := startAdmittedGroupLeader(t, h)
	if h.buildLeader.Load() == nil {
		t.Fatal("pidfd_open failed for a live child; TestPgidGateWithoutAPidfdFailsClosed covers kernels without it")
	}

	member := filepath.Join(root, "member.out")
	writeFile(t, member, []byte("build\n"))
	deliverCloseWrite(t, h, member, leader.Process.Pid)
	if _, ok := h.CloseWriteDigests()[member]; !ok {
		t.Fatal("control: the build leader's close-write was not admitted")
	}

	pgid := reap(t, leader)

	ctl := t.TempDir()
	ranAs := filepath.Join(ctl, "ran-as")
	// sh is not a group leader, so the backgrounded setsid runs in the forked
	// child itself: pid, sid and pgid are all the next pid, which the set-back
	// makes the reaped leader's.
	script := `echo ` + strconv.Itoa(pgid-1) + ` > /proc/sys/kernel/ns_last_pid || exit 0; ` +
		`setsid /bin/sleep 600 & echo $! > ` + ranAs + `; wait`
	foreign := exec.Command("/bin/sh", "-c", script)
	if err := startArmed(foreign); err != nil {
		t.Fatalf("start foreign: %v", err)
	}
	foreignDone := make(chan error, 1)
	go func() { foreignDone <- foreign.Wait() }()
	t.Cleanup(func() {
		if pid, err := readPid(ranAs); err == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		_ = foreign.Process.Kill()
		<-foreignDone
	})

	fpid, ok := 0, false
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if p, err := readPid(ranAs); err == nil {
			if g, err := unix.Getpgid(p); err == nil && g == p {
				fpid, ok = p, true
				break
			}
		}
		select {
		case <-foreignDone:
			foreignDone <- nil
			t.Skip("could not set ns_last_pid (needs CAP_SYS_ADMIN or CAP_CHECKPOINT_RESTORE over the pid namespace)")
		default:
		}
	}
	if !ok {
		t.Fatal("the foreign process never became a group leader")
	}
	if fpid != pgid {
		t.Skipf("the foreign process got pid %d, not the reaped leader's %d", fpid, pgid)
	}

	out := filepath.Join(root, "foreign.out")
	writeFile(t, out, []byte("foreign\n"))
	deliverCloseWrite(t, h, out, fpid)
	if _, ok := h.CloseWriteDigests()[out]; ok {
		t.Fatalf("pid %d leads a new group that reused the build's pgid %d, and its close-write was admitted as the build's", fpid, pgid)
	}
}

// Codex r8 on #15886: a leader that has exited but is not reaped is a zombie.
// getpgid still answers for it and its pidfd is readable, so the gate called
// the group gone, and the build's own final close-writes (read after the
// leader exited, before cilock reaped it) were dropped as foreign with no
// close-record recovery and nothing counted. Such a close must be held as an
// exited close, so AttributeExitedClosers decides it from the close record or
// counts it as unattributed.
func TestCloseWriteFromAnExitedUnreapedLeaderIsHeldNotDropped(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	leader := startAdmittedGroupLeader(t, h)
	pid := leader.Process.Pid
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	// Wait for the zombie without reaping it: the pidfd turns readable.
	f := h.buildLeader.Load()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if exited, err := h.leaderExited(f); err == nil && exited {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the leader never exited")
		}
	}
	if g, err := unix.Getpgid(pid); err != nil || g != pid {
		t.Skipf("the unreaped leader's pgid does not resolve (%d, %v); cannot stage the zombie window", g, err)
	}
	out := filepath.Join(root, "final.out")
	writeFile(t, out, []byte("the build's last write\n"))
	deliverCloseWrite(t, h, out, pid)
	build, foreign := h.AttributeExitedClosers(func(ExitedClose) bool { return true })
	if len(build) != 1 || build[0].Path != out {
		t.Fatalf("the zombie leader's close-write was not held for attribution: build %v foreign %v", build, foreign)
	}
}

func readPid(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

// skipWithoutPidfdMsg names why a test that needs the build's group admitted
// cannot run: without pidfd_open the gate fails closed and admits no group.
const skipWithoutPidfdMsg = "no pidfd_open on this kernel (before 5.3): the pgid gate fails closed and admits no build group (TestPgidGateWithoutAPidfdFailsClosed covers it)"

// skipWithoutPidfd skips a test that needs the gate to admit the build's group
// on a kernel the probe shows has no pidfd_open.
func skipWithoutPidfd(t *testing.T) {
	t.Helper()
	if !pidfdOpenWorks() {
		t.Skip(skipWithoutPidfdMsg)
	}
}

// pidfdOpenWorks probes pidfd_open on this process: ENOSYS means the kernel
// predates it (5.3).
func pidfdOpenWorks() bool {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}

// Codex, #15886: without a pidfd the gate compared the leader's start time,
// in clock ticks, so a group that reused the leader's pid within the tick the
// leader started in passed as the build's. No timing is needed to show it: a
// live leader has exactly its own start tick, which is the same-tick reuse's
// view. With no task-bound identity for the leader, the gate fails closed: a
// close-write from a matching pgid is not the build's, and the attestation is
// told why (a pgid-leader-unbound count). This runs on every kernel, by
// making pidfd_open fail.
func TestPgidGateWithoutAPidfdFailsClosed(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	h.pidfdOpen = func(int, int) (int, error) { return -1, unix.ENOSYS }
	leader := exec.Command("/bin/sleep", "600")
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(leader); err != nil {
		t.Fatalf("start group leader: %v", err)
	}
	t.Cleanup(func() {
		_ = leader.Process.Kill()
		_ = leader.Wait()
	})
	h.SetBuildPgid(leader.Process.Pid)

	out := filepath.Join(root, "same-tick.out")
	writeFile(t, out, []byte("unbound\n"))
	deliverCloseWrite(t, h, out, leader.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; ok {
		t.Fatalf("pgid %d matched with no pidfd for its leader, and the close-write was admitted on an identity that cannot tell same-tick reuse apart", leader.Process.Pid)
	}
	if got := h.GetStats().PgidLeaderUnbound; got != 1 {
		t.Fatalf("PgidLeaderUnbound = %d, want 1: the attestation must say the build's group could not be proven", got)
	}

	// A pgid that does not match is plain foreign, not unbound.
	other := filepath.Join(root, "other.out")
	writeFile(t, other, []byte("other\n"))
	deliverCloseWrite(t, h, other, 1)
	if got := h.GetStats().PgidLeaderUnbound; got != 1 {
		t.Fatalf("PgidLeaderUnbound = %d after a non-matching pgid, want it unchanged at 1", got)
	}
}

// startTracedLeader starts a process-group leader under PTRACE_TRACEME from
// a goroutine locked to its OS thread, so the child's tracer is that thread,
// as the ptrace tracer's build leader is. The child stops at its exec and
// stays there. It returns the child's pid and the tracer thread's tid; the
// cleanup kills and reaps the child from the same thread. It skips when this
// host refuses ptrace of a child (Yama ptrace_scope 3).
func startTracedLeader(t *testing.T) (pid, tracer int) {
	t.Helper()
	type started struct {
		pid, tid int
		err      error
	}
	startedc := make(chan started, 1)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		c := exec.Command("/bin/sleep", "600")
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Ptrace: true}
		if err := startArmed(c); err != nil {
			startedc <- started{err: err}
			return
		}
		startedc <- started{pid: c.Process.Pid, tid: unix.Gettid()}
		<-stop
		_ = c.Process.Kill()
		_ = c.Wait()
	}()
	s := <-startedc
	if s.err != nil {
		<-stopped
		t.Skipf("cannot start a ptraced child here: %v", s.err)
	}
	t.Cleanup(func() { close(stop); <-stopped })
	return s.pid, s.tid
}

// rcv, #15886: with no pidfd (Rocky 8's 4.18), the ptrace tracer still names
// the build: a process cilock traces is the build's, and the kernel never
// makes a foreign process cilock's tracee. The gate admits a pgid match only
// when the opener's TracerPid is cilock's tracer thread.
func TestPgidGateWithoutAPidfdAdmitsCilocksTraceeOnly(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	h.pidfdOpen = func(int, int) (int, error) { return -1, unix.ENOSYS }

	leader, tracer := startTracedLeader(t)
	h.SetBuildPgid(leader)
	if got := h.buildTracer.Load(); got != int64(tracer) {
		t.Fatalf("buildTracer = %d, want the tracer thread %d", got, tracer)
	}
	built := filepath.Join(root, "built.out")
	writeFile(t, built, []byte("build\n"))
	deliverCloseWrite(t, h, built, leader)
	if _, ok := h.CloseWriteDigests()[built]; !ok {
		t.Fatalf("close-write from cilock's own tracee %d was not admitted", leader)
	}
	if got := h.GetStats().PgidLeaderUnbound; got != 0 {
		t.Fatalf("PgidLeaderUnbound = %d for a proven tracee, want 0", got)
	}

	// A group that holds the build's pgid number but is not cilock's tracee
	// (TracerPid 0), as a setsid process that reused the number would be.
	foreign := exec.Command("/bin/sleep", "600")
	foreign.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(foreign); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = foreign.Process.Kill(); _ = foreign.Wait() })
	h.buildPgid.Store(int64(foreign.Process.Pid))
	out := filepath.Join(root, "foreign.out")
	writeFile(t, out, []byte("foreign\n"))
	deliverCloseWrite(t, h, out, foreign.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; ok {
		t.Fatalf("pid %d leads a group with the build's pgid number, is not cilock's tracee, and was admitted", foreign.Process.Pid)
	}
	// The tracer is a lineage source: it says the sender is not the build's,
	// and the sender holds the build's pgid number, so the disagreement is
	// counted (a gap), not left to the pgid fallback (#16395).
	if s := h.GetStats(); s.LineageDisputed != 1 || s.PgidLeaderUnbound != 0 {
		t.Fatalf("LineageDisputed = %d, PgidLeaderUnbound = %d; want 1 and 0", s.LineageDisputed, s.PgidLeaderUnbound)
	}
}

// A TracerPid that cannot be read (the opener exited between getpgid and the
// read) is never permission: the close is foreign and counted.
func TestPgidGateTracerReadErrorFailsClosed(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	h.pidfdOpen = func(int, int) (int, error) { return -1, unix.ENOSYS }
	leader := exec.Command("/bin/sleep", "600")
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(leader); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = leader.Process.Kill(); _ = leader.Wait() })
	h.SetBuildPgid(leader.Process.Pid)
	h.buildTracer.Store(int64(unix.Gettid()))
	h.readTracerPid = func(int) (int, error) { return 0, errors.New("no such process") }

	out := filepath.Join(root, "gone.out")
	writeFile(t, out, []byte("gone\n"))
	deliverCloseWrite(t, h, out, leader.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; ok {
		t.Fatal("close-write admitted although the opener's tracer could not be read")
	}
	if got := h.GetStats().PgidLeaderUnbound; got != 1 {
		t.Fatalf("PgidLeaderUnbound = %d, want 1", got)
	}
}
