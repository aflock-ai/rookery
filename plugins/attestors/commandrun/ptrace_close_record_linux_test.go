// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

// holder starts a shell that holds w open to write and r open to read, and
// waits. It stands in for a tracee at its PTRACE_EVENT_EXIT stop: do_exit has
// not closed its files yet.
func holder(t *testing.T, w, r string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", `exec 3>>"$1" 4<"$2"; exec sleep 600`, "sh", w, r)
	if err := startWithoutCollector(cmd, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	// The fds are open once sleep runs with them.
	for i := 0; i < 500; i++ {
		if l, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "fd", "4")); err == nil && l == r {
			return cmd
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("holder never opened its files")
	return nil
}

func fileKey(t *testing.T, p string) (dev, ino uint64) {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	return uint64(st.Dev), st.Ino //nolint:unconvert // Stat_t field widths differ across GOARCH
}

// Under ptrace an exited closer had no close record at all, so every close
// whose closer exited before the handler read it was unattributed: all.txt
// in tracebench's file-read, written by xargs' cats, carried the
// fanotify-closers-unattributed gap in some runs and not others (A/A
// REJECT-FIDELITY). A tracee's exit stop comes before do_exit closes its
// files, so the files it holds to write are read there: the closes that exit
// makes are the build's.
func TestAPtraceExitStopRecordsTheFilesItHeldOpenToWrite(t *testing.T) {
	dir := t.TempDir()
	w, r := filepath.Join(dir, "all.txt"), filepath.Join(dir, "input.txt")
	for _, p := range []string{w, r} {
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := holder(t, w, r)
	pid := cmd.Process.Pid

	rec := newPtraceCloseRecord(0, nil, nil)
	rec.noteBorn(pid, 0)
	rec.noteExit(pid, pid)

	wd, wi := fileKey(t, w)
	if seen, ok, err := rec.Lookup(wd, wi, pid); err != nil || !ok || !seen.Build || seen.Other {
		t.Fatalf("the file the tracee held to write: seen %+v ok=%v err=%v, want Build", seen, ok, err)
	}
	rd, ri := fileKey(t, r)
	if _, ok, _ := rec.Lookup(rd, ri, pid); ok {
		t.Fatal("a file held only to read was recorded: its close is no close-write")
	}
	if _, ok, _ := rec.Lookup(wd, wi, pid+1); ok {
		t.Fatal("another pid's close of the written file was recorded as this tracee's")
	}

	isBuild, tally := exitedCloserVerdict(rec)
	if !isBuild(fanotify.ExitedClose{Path: w, Pid: pid, Dev: wd, Ino: wi, Seq: 1}) {
		t.Fatal("the verdict did not take the exit record")
	}
	if isBuild(fanotify.ExitedClose{Path: w, Pid: pid + 1, Dev: wd, Ino: wi, Seq: 1}) {
		t.Fatal("a closer the record does not name was admitted")
	}
	if unread, off := tally(); unread != 1 || off != closerRecordUnread {
		t.Fatalf("tally = %d %q, want the one unnamed closer counted", unread, off)
	}
}

// The record has a cap. Past it a close may be one it could not hold, so it
// says so and the verdict admits none: every exited close is counted.
func TestAFullPtraceCloseRecordAdmitsNoExitedClose(t *testing.T) {
	dir := t.TempDir()
	w, r := filepath.Join(dir, "a.out"), filepath.Join(dir, "b.in")
	for _, p := range []string{w, r} {
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := holder(t, w, r)
	pid := cmd.Process.Pid
	rec := newPtraceCloseRecord(1, nil, nil)
	rec.noteFile(1, 1, 7)
	rec.noteExit(pid, pid) // over the cap
	if n, err := rec.Overflowed(); err != nil || n == 0 {
		t.Fatalf("Overflowed = %d %v, want the dropped entry counted", n, err)
	}
	wd, wi := fileKey(t, w)
	isBuild, tally := exitedCloserVerdict(rec)
	if isBuild(fanotify.ExitedClose{Path: w, Pid: pid, Dev: wd, Ino: wi}) {
		t.Fatal("a full record admitted a close")
	}
	if _, off := tally(); off != closerRecordOverflow {
		t.Fatalf("off = %q, want %q", off, closerRecordOverflow)
	}
}

// coreutils' close_stdout closes the output before exit, so by the exit stop
// the descriptor is gone and the stop shows nothing (tracebench A/A, 1 in 10
// file-read runs under ptrace kept the gap with only the exit-stop record).
// The tracer saw the open itself: a write-intent open records the file then.
func TestAWriteOpenIsRecordedThoughItIsClosedBeforeExit(t *testing.T) {
	out := filepath.Join(t.TempDir(), "all.txt")
	if err := os.WriteFile(out, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	pin, err := unix.Open(out, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pin) }()
	p := &ptraceContext{closeRecord: newPtraceCloseRecord(0, nil, nil), threadGroup: map[int]int{4242: 4200}}
	p.noteHeldToWrite(4242, pin)
	d, i := fileKey(t, out)
	if seen, ok, _ := p.closeRecord.Lookup(d, i, 4200); !ok || !seen.Build {
		t.Fatal("the write-open was not recorded under the opener's thread group")
	}
	if _, ok, _ := p.closeRecord.Lookup(d, i, 4242); ok {
		t.Fatal("recorded under the thread id; fanotify names the thread group")
	}
	(&ptraceContext{}).noteHeldToWrite(4242, pin) // no record: no-op
}

// A pid outlives its process. Once a tracee that held a file to write is
// reaped, the kernel can give its number to a process outside the build, which
// can write and close the same file and exit before the handler reads that
// close: the record would then name the build for it. Nothing counts how many
// numbers the allocator has handed out (a fork refused after alloc_pid burns
// one and is counted nowhere), so no count bounds it. The queue does: a close
// the kernel queued in the number's name before the wait that freed it is
// read at or below the fence that wait read first, and a close a later holder
// makes is queued after it. So a close read at or below the fence is the
// tracee's, and one read above it is unread, whatever the record holds, as is
// every close of a number freed by a wait that could not read the fence
// (fence 0).
func TestAClosePastTheFreedNumbersFenceAttributesNothing(t *testing.T) {
	const dev, ino, pid = 7, 42, 4300
	for _, tc := range []struct {
		name  string
		freed bool
		fence uint64
		seq   uint64
		want  bool
	}{
		{"the number was never freed", false, 0, 900, true},
		{"read before the fence: the tracee's own close", true, 100, 99, true},
		{"read at the fence", true, 100, 100, true},
		{"read past the fence: a later holder's, maybe", true, 100, 101, false},
		{"freed by a wait that could not read the fence", true, 0, 11, false},
		{"read at or below the fence its tracee was seen by: a previous holder's, maybe", false, 0, 10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := newPtraceCloseRecord(0, nil, nil)
			rec.noteFile(dev, ino, pid)
			rec.noteBorn(pid, 10)
			rec.noteBorn(pid, 50) // a later sighting keeps the first fence
			if tc.freed {
				rec.noteFreed(pid, tc.fence)
				rec.noteFreed(pid, tc.fence+1000) // a later free keeps the first fence
			}
			isBuild, tally := exitedCloserVerdict(rec)
			ec := fanotify.ExitedClose{Path: "/ws/all.txt", Pid: pid, Dev: dev, Ino: ino, Seq: tc.seq}
			if got := isBuild(ec); got != tc.want {
				t.Fatalf("isBuild = %v, want %v", got, tc.want)
			}
			wantUnread := uint64(0)
			if !tc.want {
				wantUnread = 1
			}
			if unread, _ := tally(); unread != wantUnread {
				t.Fatalf("unread = %d, want %d", unread, wantUnread)
			}
		})
	}
}

// The fence a wait reads is the handler's: no record fence, or one that
// cannot be read, is 0, below every event.
func TestAWaitFenceThatCannotBeReadIsBelowEveryEvent(t *testing.T) {
	var none *ptraceCloseRecord
	if f := none.waitFence(1); f != 0 {
		t.Fatalf("a nil record's fence = %d", f)
	}
	if f := newPtraceCloseRecord(0, func(time.Duration) (uint64, bool) { return 77, false }, nil).waitFence(1); f != 0 {
		t.Fatalf("an unreadable fence = %d, want 0", f)
	}
	if f := newPtraceCloseRecord(0, func(time.Duration) (uint64, bool) { return 77, true }, nil).waitFence(1); f != 77 {
		t.Fatalf("fence = %d, want 77", f)
	}
}

// The tracer records the fence each number's first task was seen by, and
// each reap the number freed with the fence of the wait that took the report
// (an exec that took a sibling's number, with none at all).
func TestTheTracerRecordsEveryFreedNumberWithItsWaitsFence(t *testing.T) {
	p := &ptraceContext{closeRecord: newPtraceCloseRecord(0, func(time.Duration) (uint64, bool) { return 5, true }, func() (uint64, bool) { return 5, true })}
	p.markSeen(501)
	p.markSeen(502)
	p.reportFence = 40
	p.markReaped(501)
	p.closeRecord.noteFreed(502, 0)
	p.markReaped(502)
	for _, tc := range []struct {
		pid       int
		seq       uint64
		ownedThen bool
	}{{501, 5, false}, {501, 6, true}, {501, 40, true}, {501, 41, false}, {502, 6, false}} {
		if got := p.closeRecord.NumberHeld(tc.pid, tc.seq); got != tc.ownedThen {
			t.Fatalf("pid %d seq %d: held %v, want %v", tc.pid, tc.seq, got, tc.ownedThen)
		}
	}
}

// With a close record the loop's blocking wait peeks at a report (waitid,
// WNOWAIT) before it takes it, so an exit is taken only after the fence was
// read with the task dead. A build with children traced that way still runs
// to its end with its exit code, and every number it freed is recorded with a
// fence read for that wait.
func TestATraceWithACloseRecordRunsToItsEnd(t *testing.T) {
	runtime.LockOSThread() // the tracer is the thread that started the tracee
	defer runtime.UnlockOSThread()
	cmd := exec.Command("/bin/sh", "-c", "/bin/true; /bin/true & wait; exit 3")
	cmd.SysProcAttr = &unix.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var reads uint64
	p := &ptraceContext{
		parentPid:   cmd.Process.Pid,
		mainProgram: "/bin/sh",
		processes:   make(map[int]*ProcessInfo),
		hash:        defaultHashes(),
		closeRecord: newPtraceCloseRecord(0, func(time.Duration) (uint64, bool) { reads++; return reads, true }, func() (uint64, bool) { return 0, true }),
	}
	if err := p.runTrace(); err != nil {
		t.Fatal(err)
	}
	if p.exitCode != 3 {
		t.Fatalf("exit code %d, want 3", p.exitCode)
	}
	p.closeRecord.mu.Lock()
	freed := len(p.closeRecord.freed)
	zero := 0
	for _, f := range p.closeRecord.freed {
		if f == 0 {
			zero++
		}
	}
	p.closeRecord.mu.Unlock()
	if freed < 2 || zero != 0 {
		t.Fatalf("%d numbers freed, %d without a fence; want both children's, each with one", freed, zero)
	}
}

// A first sighting whose fence cannot be read holds no close: a previous
// holder's may lie below any fence the tracer could have read.
func TestAnUnreadableBirthFenceHoldsNoClose(t *testing.T) {
	rec := newPtraceCloseRecord(0, func(time.Duration) (uint64, bool) { return 9, true }, func() (uint64, bool) { return 0, false })
	rec.noteSeen(4300)
	if rec.NumberHeld(4300, 1) || rec.NumberHeld(4300, 1<<40) {
		t.Fatal("a number seen with no readable fence held a close")
	}
	var none *ptraceCloseRecord
	none.noteSeen(4300) // no record: no-op
}

// A reaping wait lets the handler empty its queue only for a thread group the
// record names: every other wait reads the fence at once.
func TestOnlyANamedGroupsReapWaitsForTheQueue(t *testing.T) {
	var waits []time.Duration
	rec := newPtraceCloseRecord(0, func(w time.Duration) (uint64, bool) { waits = append(waits, w); return 1, true }, nil)
	rec.noteFile(7, 42, 4300)
	rec.waitFence(4300)
	rec.waitFence(4301)
	rec.waitFence(-1)
	if len(waits) != 3 || waits[0] != freeFenceWait || waits[1] != 0 || waits[2] != 0 {
		t.Fatalf("waits %v, want [%v 0 0]", waits, freeFenceWait)
	}
}

// A process that traces can have children that are not tracees, with their
// own waiter (an exec.Cmd's Wait). When that waiter takes one between the
// loop's peek and its take, the take finds no such child (ECHILD). That child
// was never the loop's, so the loop looks again; it used to end the trace with
// "no child processes" (kernel-matrix run 41955091239, ubuntu2204 and
// ubuntu2604, where such a child was a helper process a test had started).
func TestTheBlockingWaitLooksAgainWhenAnotherWaiterTookTheChild(t *testing.T) {
	foreign := exec.Command("/bin/true")
	if err := foreign.Start(); err != nil {
		t.Fatal(err)
	}
	var info unix.Siginfo
	if err := unix.Waitid(unix.P_PID, foreign.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil); err != nil {
		t.Fatal(err) // a zombie now, so it is the first report the loop peeks at
	}
	release, hold, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	build := exec.Command("/bin/sh", "-c", "read _")
	build.Stdin = release
	if err := build.Start(); err != nil {
		t.Fatal(err)
	}
	_ = release.Close()
	defer func() { _ = build.Process.Kill(); _ = hold.Close() }()

	took := false
	p := &ptraceContext{closeRecord: newPtraceCloseRecord(0, func(time.Duration) (uint64, bool) {
		if !took {
			// The other waiter wins the race for the child the loop
			// peeked at; then the build is let go.
			took = true
			var ws unix.WaitStatus
			if _, err := unix.Wait4(foreign.Process.Pid, &ws, 0, nil); err != nil {
				t.Errorf("the other waiter could not take its child: %v", err)
			}
			_ = hold.Close()
		}
		return 0, true
	}, nil)}
	for {
		var ws unix.WaitStatus
		pid, err := p.waitBlocking(&ws)
		if err != nil {
			t.Fatalf("waitBlocking: %v (the build, pid %d, was still to be reported)", err, build.Process.Pid)
		}
		if pid == build.Process.Pid {
			break
		}
		// Another child of this test binary: not ours to judge.
	}
	if !took {
		t.Fatal("the fence was never read: the loop did not take the foreign child's exit through wait4")
	}
}
