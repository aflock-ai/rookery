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

package commandrun

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fileRecvSource takes one descriptor from outside the trace, over a socket
// (recv <sock>) or with pidfd_getfd (getfd <pid> <fd>), and prints what it
// reads through it; "none" takes nothing. No open of the file runs in the
// traced process, so only the receipt can show the read happened.
const fileRecvSource = `#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fd = -1;
    if (argc > 2 && strcmp(argv[1], "recv") == 0) {
        char data[1];
        char ctl[CMSG_SPACE(sizeof(int))];
        struct iovec iov = { data, sizeof data };
        struct msghdr m = {0};
        m.msg_iov = &iov; m.msg_iovlen = 1; m.msg_control = ctl; m.msg_controllen = sizeof ctl;
        if (recvmsg(atoi(argv[2]), &m, 0) < 0) { perror("recvmsg"); return 1; }
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        if (!c || c->cmsg_type != SCM_RIGHTS) { fprintf(stderr, "no fd\n"); return 1; }
        memcpy(&fd, CMSG_DATA(c), sizeof fd);
    } else if (argc > 3 && strcmp(argv[1], "getfd") == 0) {
        int pfd = (int)syscall(434 /* pidfd_open */, atoi(argv[2]), 0);
        if (pfd < 0) { int e = errno; perror("pidfd_open"); return e == ENOSYS ? 77 : 1; }
        fd = (int)syscall(438 /* pidfd_getfd */, pfd, atoi(argv[3]), 0);
        if (fd < 0) { int e = errno; perror("pidfd_getfd"); return (e == EPERM || e == ENOSYS) ? 77 : 1; }
    } else {
        printf("none");
        return 0;
    }
    char buf[256];
    ssize_t n = pread(fd, buf, sizeof buf, 0);
    if (n < 0) { perror("pread"); return 1; }
    fwrite(buf, 1, (size_t)n, stdout);
    return 0;
}
`

// A file a process outside the trace hands the build, over SCM_RIGHTS or
// with pidfd_getfd, is read with no open: no record names it. The trace must
// never be silent about it: each backend counts the receipt, and coverage
// reports files-received, so a reader of the trace cannot take its reads as
// complete. A build that receives nothing has no such gap.
func TestReceivedRegularFileIsNeverSilentlyAbsent(t *testing.T) {
	keepBuildPrivileged(t) // pidfd_getfd of the test process: CAP_SYS_PTRACE
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "filerecv", fileRecvSource)
	makeTraceeWorkspaceAccessible(bin)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	const body = "OUTSIDE-BYTES-never-opened-by-the-build"
	if err := os.WriteFile(outside, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	received := func(rc *CommandRun, backend string) uint64 {
		d := rc.Summary.Diagnostics
		if backend == "ptrace" {
			return d.PtraceFilesReceived
		}
		if d.Capture == nil || d.Capture.Writers == nil {
			return 0
		}
		return d.Capture.Writers.FilesReceived
	}
	gap := func(rc *CommandRun) (TraceGap, bool) {
		for _, g := range rc.Summary.Coverage.Gaps {
			if g.Kind == GapFilesReceived {
				return g, true
			}
		}
		return TraceGap{}, false
	}
	for _, backend := range []string{"ptrace", "ebpf"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, backend)
			t.Setenv(EnvVarFanotify, "off")
			if backend == "ebpf" {
				skipIfNoEBPFCaps(t) // probes the tracer's capabilities, skipping where it cannot load
			}
			run := func(t *testing.T, argv []string) *CommandRun {
				t.Helper()
				rc, err := runIOChannelTraced(t, t.TempDir(), append([]string{bin}, argv...))
				if err != nil {
					t.Fatalf("attest: %v", err)
				}
				if rc.ExitCode == 77 {
					t.Skipf("refused here: %s", firstLine(rc.Stderr))
				}
				if rc.ExitCode != 0 {
					t.Fatalf("filerecv exit %d: %s", rc.ExitCode, rc.Stderr)
				}
				if rc.Summary == nil || rc.Summary.Coverage == nil {
					t.Fatal("no summary coverage")
				}
				return rc
			}
			expectReceived := func(t *testing.T, rc *CommandRun) {
				t.Helper()
				if rc.Stdout != body {
					t.Fatalf("filerecv read %q, want the outside file's bytes", rc.Stdout)
				}
				if n := received(rc, backend); n == 0 {
					t.Errorf("a received file read by the build was counted %d times, want at least 1", n)
				}
				if g, ok := gap(rc); !ok || g.Count == 0 {
					t.Errorf("coverage gaps %+v: want %s with a count", rc.Summary.Coverage.Gaps, GapFilesReceived)
				}
				if rc.Summary.Coverage.Complete {
					t.Error("coverage complete with a received file read")
				}
			}
			t.Run("scm-rights", func(t *testing.T) {
				fd, err := unix.Open(outside, unix.O_RDONLY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = unix.Close(fd) })
				sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = unix.Close(sp[0]); _ = unix.Close(sp[1]) })
				// Queued before the build starts: the file is in no table the
				// attach scan reads, only the socket end is inherited.
				if err := unix.Sendmsg(sp[0], []byte{0}, unix.UnixRights(fd), nil, 0); err != nil {
					t.Fatal(err)
				}
				if _, err := unix.FcntlInt(uintptr(sp[1]), unix.F_SETFD, 0); err != nil {
					t.Fatal(err)
				}
				expectReceived(t, run(t, []string{"recv", strconv.Itoa(sp[1])}))
			})
			t.Run("pidfd-getfd", func(t *testing.T) {
				fd, err := unix.Open(outside, unix.O_RDONLY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = unix.Close(fd) })
				expectReceived(t, run(t, []string{"getfd", strconv.Itoa(os.Getpid()), strconv.Itoa(fd)}))
			})
			t.Run("nothing-received-no-gap", func(t *testing.T) {
				rc := run(t, []string{"none"})
				if n := received(rc, backend); n != 0 {
					t.Errorf("a build that received nothing counted %d received files", n)
				}
				if g, ok := gap(rc); ok {
					t.Errorf("a build that received nothing has the gap %+v", g)
				}
			})
		})
	}
}

// filesPassedIn counts a descriptor the call added or changed, and counts one
// when either table is unknown.
func TestFilesPassedIn(t *testing.T) {
	a, b := fdFile{1, 10}, fdFile{1, 11}
	for _, c := range []struct {
		name          string
		before, after map[int]fdFile
		entered       bool
		dirty         bool
		want          uint64
	}{
		{"unchanged", map[int]fdFile{3: a}, map[int]fdFile{3: a}, true, false, 0},
		{"one added", map[int]fdFile{3: a}, map[int]fdFile{3: a, 4: b}, true, false, 1},
		{"same number, another file", map[int]fdFile{3: a}, map[int]fdFile{3: b}, true, false, 1},
		{"one closed", map[int]fdFile{3: a}, map[int]fdFile{}, true, false, 0},
		{"entry unseen", map[int]fdFile{}, map[int]fdFile{}, false, false, 1},
		{"entry table unread", nil, map[int]fdFile{}, true, false, 1},
		{"exit table unread", map[int]fdFile{}, nil, true, false, 1},
		{"unchanged, but a sharing task closed a descriptor during the call", map[int]fdFile{3: a}, map[int]fdFile{3: a}, true, true, 1},
		{"one added and dirty", map[int]fdFile{3: a}, map[int]fdFile{3: a, 4: b}, true, true, 1},
	} {
		if got := filesPassedIn(c.before, c.after, c.entered, c.dirty); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// A descriptor-passing call under ptrace that leaves a new regular file in
// the caller's table counts it; one that changes nothing counts none. The
// caller is a child shell whose table changes only when told to: the test
// binary's own table changes under it as other goroutines open and close
// files, and a descriptor closed between the directory read and its stat
// makes the table unknown, which counts one (kernel matrix, ubuntu2204, on
// #19606).
func TestPtracePassExitCountsANewRegularFile(t *testing.T) {
	reg := filepath.Join(t.TempDir(), "r")
	if err := os.WriteFile(reg, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", `echo ready; read _; exec 7<"$1" 8<"$2"; echo opened; read _`, "sh", reg, t.TempDir())
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close(); _ = cmd.Wait() }()
	out := bufio.NewReader(outPipe)
	waitFor := func(want string) {
		t.Helper()
		line, err := out.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != want {
			t.Fatalf("child said %q (%v), want %q", line, err, want)
		}
	}
	pid := cmd.Process.Pid
	p := &ptraceContext{threadGroup: map[int]int{pid: pid}}

	waitFor("ready")
	p.notePassEntry(pid)
	p.passExit(pid)
	if p.filesReceived != 0 {
		t.Fatalf("a call that changed no descriptor counted %d", p.filesReceived)
	}
	p.notePassEntry(pid)
	if _, err := in.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	waitFor("opened")
	p.passExit(pid)
	if p.filesReceived != 1 {
		t.Errorf("a call after which a new regular file and a directory are in the table counted %d, want 1", p.filesReceived)
	}
}

// Coverage turns the counts into the files-received gap: on ptrace its count;
// on eBPF its count when receipts were observed, else one uncounted gap.
func TestFilesReceivedGap(t *testing.T) {
	gaps := func(backend string, d TraceDiagnostics) []TraceGap {
		var out []TraceGap
		add := func(k string, n uint64, why string) { out = append(out, TraceGap{Kind: k, Count: n, Detail: why}) }
		addCount := func(k string, n uint64, why string) {
			if n > 0 {
				add(k, n, why)
			}
		}
		filesReceivedGap(backend, d, add, addCount)
		return out
	}
	observed := func(n uint64) TraceDiagnostics {
		return TraceDiagnostics{Capture: &CaptureDiagnostics{Writers: &WritersDiagnostics{FilesReceived: n, ReceiptsObserved: true}}}
	}
	for _, c := range []struct {
		name    string
		backend string
		d       TraceDiagnostics
		want    []uint64 // one entry per gap, its count
	}{
		{"ptrace none", TraceBackendPtrace, TraceDiagnostics{}, nil},
		{"ptrace two", TraceBackendPtrace, TraceDiagnostics{PtraceFilesReceived: 2}, []uint64{2}},
		{"ebpf observed none", TraceBackendEBPF, observed(0), nil},
		{"ebpf observed three", TraceBackendEBPF, observed(3), []uint64{3}},
		{"ebpf no writers capture", TraceBackendEBPF, TraceDiagnostics{}, []uint64{0}},
		{"ebpf not observed", TraceBackendEBPF, TraceDiagnostics{Capture: &CaptureDiagnostics{Writers: &WritersDiagnostics{FilesReceived: 0}}}, []uint64{0}},
	} {
		got := gaps(c.backend, c.d)
		if len(got) != len(c.want) {
			t.Errorf("%s: gaps %+v, want %d", c.name, got, len(c.want))
			continue
		}
		for i, g := range got {
			if g.Kind != GapFilesReceived || g.Count != c.want[i] || !strings.Contains(g.Detail, "receive") {
				t.Errorf("%s: gap %+v, want %s count %d", c.name, g, GapFilesReceived, c.want[i])
			}
		}
	}
	if _, ok := gapDimensionTable[GapFilesReceived]; !ok {
		t.Errorf("%s has no dimensions entry", GapFilesReceived)
	}
}

// Codex on #19606 (1): a task sharing the receiver's descriptor table can
// read the received file and close it before the exit stop reads the table,
// so the tables before and after match. Its close entered during the call
// (noteFDMutation), so the call counts a receipt it cannot rule out.
func TestPtracePassExitCountsAReceiptASiblingMayHaveClosed(t *testing.T) {
	self := os.Getpid()
	const sibling = 1 << 30
	p := &ptraceContext{threadGroup: map[int]int{self: self, sibling: self}}
	p.notePassEntry(self)
	p.noteFDMutation(sibling, fdRange{lo: 3, hi: 3}) // the sibling's close entered mid-call
	p.passExit(self)
	if p.filesReceived == 0 {
		t.Error("a passing call during which a task sharing the table closed a descriptor counted no receipt")
	}
	p = &ptraceContext{threadGroup: map[int]int{self: self, sibling: self}}
	p.noteFDMutation(sibling, fdRange{lo: 0, hi: ^uint64(0)}) // close_range already in flight at the entry
	p.notePassEntry(self)
	p.passExit(self)
	if p.filesReceived == 0 {
		t.Error("a passing call entered with a close_range in flight counted no receipt")
	}
}

// Codex on #19606 (2): a descriptor whose stat fails (closed between the
// directory read and the stat, or unreadable) is unknown, never "not a
// regular file": the table is unreadable and the call counts one.
func TestPtracePassExitCountsAReceiptWhoseStatFailed(t *testing.T) {
	self := os.Getpid()
	f, err := os.Open(filepath.Join(t.TempDir(), "..", filepath.Base(t.TempDir())))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	victim := fmt.Sprintf("/proc/%d/fd/%d", self, f.Fd())
	real := fdStat
	t.Cleanup(func() { fdStat = real })
	p := &ptraceContext{threadGroup: map[int]int{self: self}}
	p.notePassEntry(self)
	fdStat = func(path string, st *unix.Stat_t) error {
		if path == victim {
			return unix.ENOENT
		}
		return real(path, st)
	}
	p.passExit(self)
	if p.filesReceived == 0 {
		t.Error("a descriptor whose stat failed at the exit was taken as no regular file: no receipt counted")
	}
	if got := regularFDs(self); got != nil {
		t.Errorf("regularFDs with an unstattable descriptor = %v, want nil (unknown)", got)
	}
}

// Codex on #19606 (3): a task can leave a descriptor-passing call with no
// exit stop. recvmmsg can install one received file and block for the next
// message while a sibling reads the file and calls exit_group; the receiver
// is reaped, killed in a sibling's exec, or still inside the call when the
// trace ends. Each counts the receipt it cannot rule out, once.
func TestAReceiveLeftWithNoExitStopIsCounted(t *testing.T) {
	p := &ptraceContext{}
	p.notePassEntry(10)
	p.markReaped(10)
	if p.filesReceived != 1 {
		t.Fatalf("reaped inside a passing call: filesReceived = %d, want 1", p.filesReceived)
	}
	p.markReaped(10)
	if p.filesReceived != 1 {
		t.Fatalf("reaped twice: filesReceived = %d, want 1", p.filesReceived)
	}

	p = &ptraceContext{}
	p.notePassEntry(20)
	p.drainPassesInFlight()
	if p.filesReceived != 1 {
		t.Fatalf("inside a passing call at the trace's end: filesReceived = %d, want 1", p.filesReceived)
	}

	p = &ptraceContext{}
	p.notePassEntry(30)
	p.resolvePassInFlight(30) // the old leader, gone in a sibling's exec
	p.notePassEntry(30)       // the exec'ing thread, now under that id
	p.passExit(30)
	if p.filesReceived < 1 {
		t.Fatalf("leader killed by a sibling's exec inside a passing call: filesReceived = %d, want at least 1", p.filesReceived)
	}

	p = &ptraceContext{}
	p.markReaped(40)
	p.drainPassesInFlight()
	if p.filesReceived != 0 {
		t.Fatalf("a task in no passing call counted %d", p.filesReceived)
	}
}
