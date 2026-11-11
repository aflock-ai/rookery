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
	"fmt"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The build-scope gate used to admit an event only when its sender was in the
// build's process group. A build process that calls setsid() or setpgid()
// (a daemon, a test harness, ssh-agent, `setsid make`) leaves the group but
// not the build, so its reads and writes were released unhashed as foreign:
// on rocky8, ubuntu2204 and ubuntu2604 a setsid child's product fell back to
// trace-pathhash (trbugs M4). These tests drive the gate with a lineage
// source, which binds a sender to the build by fork descent, as the eBPF
// tracer's task_storage.lineage and the ptrace tracer's TracerPid do.

// startOutsideGroup starts a process in a session (and so a group) of its
// own, like a build child that called setsid. It keeps running until the
// test ends.
func startOutsideGroup(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/bin/sleep", "600")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := startArmed(cmd); err != nil {
		t.Fatalf("start setsid process: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if g, err := unix.Getpgid(cmd.Process.Pid); err != nil || g != cmd.Process.Pid {
		t.Fatalf("setsid process %d: pgid %d, %v; want its own group", cmd.Process.Pid, g, err)
	}
	return cmd
}

// pidfdPid reads the pid a pidfd refers to from /proc/self/fdinfo.
func pidfdPid(fd int) (int, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Pid:"); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, errors.New("no Pid in fdinfo")
}

// lineageOf is a lineage source that answers for the pids in build, from
// the pidfd the gate hands it, the way the eBPF source reads task storage.
func lineageOf(t *testing.T, build ...int) Lineage {
	t.Helper()
	return func(pidfd int) (bool, error) {
		pid, err := pidfdPid(pidfd)
		if err != nil {
			return false, err
		}
		for _, p := range build {
			if p == pid {
				return true, nil
			}
		}
		return false, nil
	}
}

func newLineageHandler(t *testing.T, root string) *Handler {
	t.Helper()
	skipWithoutPidfd(t)
	return newCloseWriteHandler(t, root)
}

// A setsid child of the build is the build's: its close-write gets the
// event-time digest and its read is hashed, as for any member of the group.
func TestLineageAdmitsASetsidChildOfTheBuild(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	startAdmittedGroupLeader(t, h)
	child := startOutsideGroup(t)
	h.SetBuildLineage(lineageOf(t, child.Process.Pid))

	out := filepath.Join(root, "setsid.out")
	writeFile(t, out, []byte("written in its own session\n"))
	deliverCloseWrite(t, h, out, child.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; !ok {
		t.Fatal("the setsid child's close-write was not admitted: the gate still scopes by process group")
	}
	in := filepath.Join(root, "setsid.in")
	writeFile(t, in, []byte("read in its own session\n"))
	deliverOpenPermBy(t, h, in, child.Process.Pid)
	if _, ok := h.Digests()[in]; !ok {
		t.Fatal("the setsid child's read was not hashed: the gate still scopes by process group")
	}
	s := h.GetStats()
	if s.LineageAdmitted != 2 || s.ForeignSkips != 0 || s.LineageUndecided != 0 || s.LineageDisputed != 0 {
		t.Fatalf("stats %+v: want LineageAdmitted 2 and nothing foreign, undecided or disputed", s)
	}
}

// A process outside the build's lineage is foreign whatever its group, and
// a foreign process the lineage source rules out is no gap.
func TestLineageRejectsAProcessOutsideTheBuild(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	startAdmittedGroupLeader(t, h)
	stranger := startOutsideGroup(t)
	h.SetBuildLineage(lineageOf(t)) // no one

	out := filepath.Join(root, "stranger.out")
	writeFile(t, out, []byte("not the build's\n"))
	deliverCloseWrite(t, h, out, stranger.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; ok {
		t.Fatal("a process outside the build's lineage had its close-write admitted")
	}
	s := h.GetStats()
	if s.ForeignSkips != 1 || s.LineageUndecided != 0 || s.LineageDisputed != 0 {
		t.Fatalf("stats %+v: want one foreign skip, no gap", s)
	}
}

// Process-group membership is not descent: POSIX setpgid lets any process
// in the build's session join the build's group. With a lineage source, a
// sender in the group that is not of the build's lineage is not admitted,
// and the disagreement is counted, so a lineage source that missed a build
// process can never drop it silently.
func TestLineageOverridesTheGroupAndCountsTheDispute(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	leader := startAdmittedGroupLeader(t, h)
	h.SetBuildLineage(lineageOf(t)) // not even the leader

	out := filepath.Join(root, "joined.out")
	writeFile(t, out, []byte("in the group, not the lineage\n"))
	deliverCloseWrite(t, h, out, leader.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; ok {
		t.Fatal("a sender of the build's group but not its lineage was admitted")
	}
	if s := h.GetStats(); s.LineageDisputed != 1 {
		t.Fatalf("stats %+v: want LineageDisputed 1", s)
	}
}

// With no lineage source (no eBPF lineage, no ptrace tracer) a sender
// outside the build's group may be a setsid child of the build. The gate
// cannot show it either way, so it is not admitted, and it is counted.
func TestWithoutLineageAnOutsideSenderIsCountedUndecided(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	startAdmittedGroupLeader(t, h)
	other := startOutsideGroup(t)

	out := filepath.Join(root, "undecided.out")
	writeFile(t, out, []byte("whose?\n"))
	deliverCloseWrite(t, h, out, other.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; ok {
		t.Fatal("an undecided sender was admitted")
	}
	if s := h.GetStats(); s.LineageUndecided != 1 {
		t.Fatalf("stats %+v: want LineageUndecided 1", s)
	}
}

// A lineage source that fails is no answer: the gate falls back to the
// group, admitting the group's members and counting everyone else.
func TestAFailingLineageSourceFallsBackToTheGroup(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	leader := startAdmittedGroupLeader(t, h)
	other := startOutsideGroup(t)
	h.SetBuildLineage(func(int) (bool, error) { return false, errors.New("lookup failed") })

	member := filepath.Join(root, "member.out")
	writeFile(t, member, []byte("the leader's\n"))
	deliverCloseWrite(t, h, member, leader.Process.Pid)
	if _, ok := h.CloseWriteDigests()[member]; !ok {
		t.Fatal("with the lineage source failing, the group's leader was not admitted")
	}
	out := filepath.Join(root, "other.out")
	writeFile(t, out, []byte("whose?\n"))
	deliverCloseWrite(t, h, out, other.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; ok {
		t.Fatal("with the lineage source failing, a sender outside the group was admitted")
	}
	if s := h.GetStats(); s.LineageUndecided != 1 || s.LineageAdmitted != 0 {
		t.Fatalf("stats %+v: want LineageUndecided 1, LineageAdmitted 0", s)
	}
}

// Under the ptrace tracer every build process is traced by cilock's tracer
// thread from its fork, a setsid one included. TracerPid is the lineage.
func TestTracerLineageAdmitsASetsidTracee(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	startAdmittedGroupLeader(t, h)
	child := startOutsideGroup(t)
	stranger := startOutsideGroup(t)
	const tracer = 4242
	h.buildTracer.Store(tracer)
	h.readTracerPid = func(pid int) (int, error) {
		if pid == child.Process.Pid {
			return tracer, nil
		}
		return 0, nil
	}

	out := filepath.Join(root, "tracee.out")
	writeFile(t, out, []byte("traced, own session\n"))
	deliverCloseWrite(t, h, out, child.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; !ok {
		t.Fatal("a setsid tracee of cilock's tracer thread was not admitted")
	}
	foreign := filepath.Join(root, "stranger.out")
	writeFile(t, foreign, []byte("untraced\n"))
	deliverCloseWrite(t, h, foreign, stranger.Process.Pid)
	if _, ok := h.CloseWriteDigests()[foreign]; ok {
		t.Fatal("an untraced process outside the group was admitted")
	}
	if s := h.GetStats(); s.LineageAdmitted != 1 || s.LineageUndecided != 0 {
		t.Fatalf("stats %+v: want LineageAdmitted 1, nothing undecided", s)
	}
}

// A sender that has exited cannot be asked: its close-write is held for the
// close record (AttributeExitedClosers), as before, never decided here.
func TestLineageHoldsAnExitedClosersCloseWrite(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	startAdmittedGroupLeader(t, h)
	child := startOutsideGroup(t)
	h.SetBuildLineage(lineageOf(t, child.Process.Pid))
	pid := reap(t, child)

	out := filepath.Join(root, "exited.out")
	writeFile(t, out, []byte("closed, then exited\n"))
	deliverCloseWrite(t, h, out, pid)
	build, foreign := h.AttributeExitedClosers(func(ExitedClose) bool { return true })
	if len(build) != 1 || build[0].Path != out {
		t.Fatalf("an exited closer's close-write was not held for the close record: build %v foreign %v", build, foreign)
	}
}

// Before SetBuildPgid a lineage answer places the event, and the pre-start
// counters still describe the window: a build event read there is counted
// placed and the build's, a foreign one placed only.
func TestLineagePlacesPreStartEvents(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	h.scopeBeforeStart = true
	child := startOutsideGroup(t)
	stranger := startOutsideGroup(t)
	h.SetBuildLineage(lineageOf(t, child.Process.Pid))

	out := filepath.Join(root, "early.out")
	writeFile(t, out, []byte("before the group was known\n"))
	deliverCloseWrite(t, h, out, child.Process.Pid)
	if _, ok := h.CloseWriteDigests()[out]; !ok {
		t.Fatal("a build event read before SetBuildPgid was not admitted by lineage")
	}
	other := filepath.Join(root, "early-stranger.out")
	writeFile(t, other, []byte("not the build's\n"))
	deliverCloseWrite(t, h, other, stranger.Process.Pid)
	if _, ok := h.CloseWriteDigests()[other]; ok {
		t.Fatal("a foreign event read before SetBuildPgid was admitted")
	}
	if s := h.GetStats(); s.PreStartEvents != 2 || s.PreStartBuild != 1 || s.PreStartUndecided != 0 {
		t.Fatalf("stats %+v: want PreStartEvents 2, PreStartBuild 1, PreStartUndecided 0", s)
	}
}

// Under the ptrace tracer a tracee cilock has reaped as its tracer goes back
// to its real parent as a zombie, with TracerPid 0, until that parent reaps
// it. Its last close-write can be read in that window. It exited: the close
// is held for the close record like any exited closer's, never decided
// foreign by a TracerPid it no longer has (tclimb A/A: a JVM's close in about
// 1 of 8 runs, counted as a disputed lineage).
func TestAZombieSenderIsAnExitedCloserNotAForeignOne(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	startAdmittedGroupLeader(t, h)
	// A zombie: started and exited, never waited for.
	z := exec.Command("/bin/true")
	if err := startArmed(z); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = z.Wait() })
	pid := z.Process.Pid
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err == nil && strings.Contains(string(b), ") Z ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid %d never became a zombie: %s %v", pid, b, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.buildTracer.Store(int64(os.Getpid())) // cilock's tracer thread; the zombie has TracerPid 0

	out := filepath.Join(root, "zombie.out")
	writeFile(t, out, []byte("closed while exiting\n"))
	deliverCloseWrite(t, h, out, pid)
	if s := h.GetStats(); s.LineageRejected != 0 || s.LineageDisputed != 0 {
		t.Fatalf("stats %+v: a zombie sender was decided foreign by its TracerPid", s)
	}
	build, foreign := h.AttributeExitedClosers(func(ExitedClose) bool { return true })
	if len(build) != 1 || build[0].Path != out {
		t.Fatalf("a zombie closer's close-write was not held for the close record: build %v foreign %v", build, foreign)
	}
}

// Each lineage lookup is a bpf(2) map syscall. The syscall holds
// bpf_prog_active on its CPU, and a task preempted inside it makes every
// kprobe program that CPU runs meanwhile skip: probe-events-missed, in about
// 1 tracebench A/A run in 10 (c-make, go-build), and in 8 c-make runs of 40
// with two threads of map lookups beside the build. The answer never changes
// for a task (the fork hook sets it before the task runs), so the gate asks
// once per task and answers its later events from the cache, keyed by the
// task's pidfs inode, never by its reusable pid number. A kernel without
// pidfs keeps asking every time.
func TestTheLineageSourceIsAskedOncePerTask(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	startAdmittedGroupLeader(t, h)
	child := startOutsideGroup(t)
	stranger := startOutsideGroup(t)
	inner := lineageOf(t, child.Process.Pid)
	calls := 0
	h.SetBuildLineage(func(pidfd int) (bool, error) {
		calls++
		return inner(pidfd)
	})
	in := filepath.Join(root, "in")
	writeFile(t, in, []byte("read twice\n"))
	for i := 0; i < 3; i++ {
		deliverOpenPermBy(t, h, in, child.Process.Pid)
		deliverOpenPermBy(t, h, in, stranger.Process.Pid)
	}
	s := h.GetStats()
	if s.LineageAdmitted != 3 || s.LineageRejected != 3 {
		t.Fatalf("stats %+v: want LineageAdmitted 3 and LineageRejected 3, cached or not", s)
	}
	pidfs := onPidfs(t, child.Process.Pid)
	want := 6
	// The cache keys on the pidfs inode only where it cannot repeat (lineage_linux.go: pidfs and a 64-bit inode).
	if pidfs && bits.UintSize == 64 {
		want = 2
	}
	if calls != want {
		t.Fatalf("lineage source asked %d times for 6 events of 2 tasks (pidfs %v), want %d", calls, pidfs, want)
	}
}

// A lookup that fails is no answer, so it is never cached: the next event
// from the same task asks again.
func TestAFailedLineageLookupIsAskedAgain(t *testing.T) {
	root := t.TempDir()
	h := newLineageHandler(t, root)
	startAdmittedGroupLeader(t, h)
	child := startOutsideGroup(t)
	calls := 0
	h.SetBuildLineage(func(int) (bool, error) {
		calls++
		return false, unix.EIO
	})
	in := filepath.Join(root, "in")
	writeFile(t, in, []byte("read three times\n"))
	for i := 0; i < 3; i++ {
		deliverOpenPermBy(t, h, in, child.Process.Pid)
	}
	if calls != 3 {
		t.Fatalf("lineage source asked %d times for 3 events whose lookups failed, want 3", calls)
	}
	if !onPidfs(t, child.Process.Pid) {
		t.Log("no pidfs on this kernel: nothing is cached, so this proves less")
	}
}

// onPidfs reports whether pid's pidfd lives on pidfs (Linux 6.9+), the
// kernel on which the lineage gate caches.
func onPidfs(t *testing.T, pid int) bool {
	t.Helper()
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	var fs unix.Statfs_t
	return unix.Fstatfs(fd, &fs) == nil && int64(fs.Type) == pidfsMagic //nolint:unconvert // Statfs_t.Type width differs across GOARCH
}
