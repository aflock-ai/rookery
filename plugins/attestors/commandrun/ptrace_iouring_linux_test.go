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

package commandrun

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ringEnterSource calls io_uring_enter and io_uring_register on the ring
// descriptor argv[1] names, and maps its submission queue (all an SQPOLL ring
// needs), printing each call's errno (0: it ran).
const ringEnterSource = `#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SYS_io_uring_enter
#define SYS_io_uring_enter 426
#endif
#ifndef SYS_io_uring_register
#define SYS_io_uring_register 427
#endif
int main(int argc, char **argv) {
    int fd = atoi(argv[argc - 1]);
    long r = syscall(SYS_io_uring_enter, fd, 0, 0, 0, 0, 0);
    printf("enter=%d\n", r < 0 ? errno : 0);
    r = syscall(SYS_io_uring_register, fd, 1 /* IORING_UNREGISTER_BUFFERS */, 0, 0);
    printf("register=%d\n", r < 0 ? errno : 0);
    void *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0 /* IORING_OFF_SQ_RING */);
    printf("mmap=%d\n", m == MAP_FAILED ? errno : 0);
    return 0;
}
`

// ringRecvSource receives one descriptor over the AF_UNIX socket argv[1] names
// (SCM_RIGHTS) and prints the number it arrived as; with a second argument it
// receives into a read-only header, so recvmsg installs the descriptor and
// then fails with EFAULT, and prints what recvmsg returned. It calls no io_uring
// syscall and maps nothing: a NO_MMAP|SQPOLL ring needs neither.
const ringRecvSource = `#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
int main(int argc, char **argv) {
    int s = atoi(argv[1]);
    char data[1];
    char ctl[CMSG_SPACE(sizeof(int))];
    struct iovec iov = { data, sizeof data };
    struct msghdr *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) { perror("mmap"); return 1; }
    m->msg_iov = &iov; m->msg_iovlen = 1; m->msg_control = ctl; m->msg_controllen = sizeof ctl;
    if (argc > 2) {
        /* efault: a read-only header, so the kernel installs the fd and then
           fails writing msg_flags back */
        if (mprotect(m, 4096, PROT_READ) < 0) { perror("mprotect"); return 1; }
        long r = recvmsg(s, m, 0);
        printf("recvmsg=%ld errno=%d\n", r, r < 0 ? errno : 0);
        return 0;
    }
    if (recvmsg(s, m, 0) < 0) { perror("recvmsg"); return 1; }
    struct cmsghdr *c = CMSG_FIRSTHDR(m);
    if (!c || c->cmsg_type != SCM_RIGHTS) { fprintf(stderr, "no fd\n"); return 1; }
    int fd; memcpy(&fd, CMSG_DATA(c), sizeof fd);
    printf("received=%d\n", fd);
    return 0;
}
`

// ringGetfdSource takes descriptor argv[2] of process argv[1] with
// pidfd_getfd and prints the number it got; 77 when the kernel or its
// ptrace policy refuses.
const ringGetfdSource = `#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int pfd = (int)syscall(434 /* pidfd_open */, atoi(argv[1]), 0);
    if (pfd < 0) { int e = errno; perror("pidfd_open"); return e == ENOSYS ? 77 : 1; }
    int fd = (int)syscall(438 /* pidfd_getfd */, pfd, atoi(argv[2]), 0);
    if (fd < 0) { int e = errno; perror("pidfd_getfd"); return (e == EPERM || e == ENOSYS) ? 77 : 1; }
    printf("got=%d\n", fd);
    return 0;
}
`

// ioURingParams is struct io_uring_params: 120 bytes, all zero asks for
// the defaults.
type ioURingParams [120]byte

// #15627: io_uring's I/O is memory shared with the kernel, never a syscall,
// so ptrace cannot record it. By default the tracer refuses io_uring_setup
// with ENOSYS, as a kernel without io_uring does, and the build falls back
// (chanio reports it unsupported, exit 77). Allowed, every ring is counted in
// the io-uring-untraced gap, so the loss is never silent.
func TestPtraceIOUringIsRefusedOrCounted(t *testing.T) {
	keepBuildPrivileged(t) // a case takes a ring with pidfd_getfd: CAP_SYS_PTRACE
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "chanio", chanioSource(t))
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	run := func(t *testing.T) (*CommandRun, string) {
		t.Helper()
		ws := filepath.Join(t.TempDir(), "ws")
		if err := os.MkdirAll(ws, 0o777); err != nil {
			t.Fatal(err)
		}
		in := filepath.Join(ws, "input.bin")
		if err := os.WriteFile(in, ioChannelContent("ptrace", "iouring-refused"), 0o644); err != nil {
			t.Fatal(err)
		}
		makeTraceeWorkspaceAccessible(bin)
		makeChainTraversable(ws)
		rc, err := runIOChannelTraced(t, ws, []string{bin, "iouring", in, filepath.Join(ws, "out.bin"), filepath.Join(ws, "outx.bin")})
		if err != nil {
			t.Fatalf("attest: %v", err)
		}
		if rc.Summary == nil || rc.Summary.Coverage == nil {
			t.Fatal("no summary coverage")
		}
		gaps := make([]string, 0, len(rc.Summary.Coverage.Gaps))
		for _, g := range rc.Summary.Coverage.Gaps {
			gaps = append(gaps, g.Kind)
		}
		return rc, strings.Join(gaps, ",")
	}
	t.Run("deny-by-default", func(t *testing.T) {
		t.Setenv(EnvVarPtraceIOUring, "")
		rc, gaps := run(t)
		if rc.ExitCode != 77 || !strings.Contains(rc.Stderr, "io_uring_setup") {
			t.Fatalf("chanio exit %d (%q): want 77, io_uring_setup refused", rc.ExitCode, firstLine(rc.Stderr))
		}
		if !strings.Contains(rc.Stderr, "Function not implemented") {
			t.Errorf("io_uring_setup failed with %q, want ENOSYS", firstLine(rc.Stderr))
		}
		if d := rc.Summary.Diagnostics; d.PtraceIOUringDenied != 1 || d.PtraceIOUringUntraced != 0 {
			t.Errorf("denied=%d untraced=%d, want 1 and 0", d.PtraceIOUringDenied, d.PtraceIOUringUntraced)
		}
		if strings.Contains(gaps, GapIOUringUntraced) {
			t.Errorf("a refused ring is reported untraced: %s", gaps)
		}
	})
	t.Run("allowed-is-counted", func(t *testing.T) {
		t.Setenv(EnvVarPtraceIOUring, "allow")
		rc, gaps := run(t)
		if rc.ExitCode == 77 {
			t.Skipf("io_uring unavailable on this kernel: %s", firstLine(rc.Stderr))
		}
		if rc.ExitCode != 0 {
			t.Fatalf("chanio exit %d: %s", rc.ExitCode, rc.Stderr)
		}
		if d := rc.Summary.Diagnostics; d.PtraceIOUringDenied != 0 || d.PtraceIOUringUntraced == 0 {
			t.Errorf("denied=%d untraced=%d, want 0 and >0", d.PtraceIOUringDenied, d.PtraceIOUringUntraced)
		}
		if !strings.Contains(gaps, GapIOUringUntraced) || rc.Summary.Coverage.Complete {
			t.Errorf("gaps %s complete=%v: want %s and incomplete", gaps, rc.Summary.Coverage.Complete, GapIOUringUntraced)
		}
	})
	// A ring set up outside the trace and inherited: enter and register on it
	// are refused too, so no I/O can go through it unseen.
	t.Run("deny-inherited-ring", func(t *testing.T) {
		t.Setenv(EnvVarPtraceIOUring, "")
		var params ioURingParams
		r, _, e := unix.Syscall(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&params)), 0) //nolint:gosec // G103: the kernel writes the params
		if e != 0 {
			t.Skipf("io_uring_setup in the test process: %v", e)
		}
		ring := int(r)
		t.Cleanup(func() { _ = unix.Close(ring) })
		if _, err := unix.FcntlInt(uintptr(ring), unix.F_SETFD, 0); err != nil {
			t.Fatal(err)
		}
		enter := compileC(t, t.TempDir(), "ringenter", ringEnterSource)
		ws := t.TempDir()
		makeTraceeWorkspaceAccessible(enter)
		rc, err := runIOChannelTraced(t, ws, []string{enter, strconv.Itoa(ring)})
		if err != nil || rc.ExitCode != 0 {
			t.Fatalf("ringenter exit %d (%v): %s", rc.ExitCode, err, rc.Stderr)
		}
		want := "enter=" + strconv.Itoa(int(unix.ENOSYS)) + "\nregister=" + strconv.Itoa(int(unix.ENOSYS)) +
			"\nmmap=" + strconv.Itoa(int(unix.EACCES)) + "\n"
		if rc.Stdout != want {
			t.Errorf("ringenter printed %q, want %q (enter and register ENOSYS, the SQ ring mmap EACCES)", rc.Stdout, want)
		}
		// Refused three times, and the inherited ring itself is counted: a
		// NO_MMAP ring over memory shared from outside needs no mmap.
		if d := rc.Summary.Diagnostics; d.PtraceIOUringDenied != 3 || d.PtraceIOUringUntraced != 1 {
			t.Errorf("denied=%d untraced=%d, want 3 and 1", d.PtraceIOUringDenied, d.PtraceIOUringUntraced)
		}
	})
	// A ring passed in over SCM_RIGHTS after attach, never inherited open: one
	// set up with NO_MMAP|SQPOLL needs no io_uring syscall and no mmap of the
	// ring, so only its arrival can be counted (Codex on #15652).
	for _, efault := range []bool{false, true} {
		name := "ring-received-over-a-socket-is-counted"
		if efault {
			name = "ring-received-by-a-recvmsg-that-fails-is-counted"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv(EnvVarPtraceIOUring, "")
			var params ioURingParams
			r, _, e := unix.Syscall(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&params)), 0) //nolint:gosec // G103: the kernel writes the params
			if e != 0 {
				t.Skipf("io_uring_setup in the test process: %v", e)
			}
			ring := int(r)
			t.Cleanup(func() { _ = unix.Close(ring) })
			sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Close(sp[0]); _ = unix.Close(sp[1]) })
			// Queued before the build starts, so the ring is in no descriptor
			// table the attach scan reads; only the socket end is inherited.
			if err := unix.Sendmsg(sp[0], []byte{0}, unix.UnixRights(ring), nil, 0); err != nil {
				if errors.Is(err, unix.EINVAL) {
					t.Skip("this kernel refuses to send an io_uring descriptor over SCM_RIGHTS (705318a99a13, 6.7 and stable)")
				}
				t.Fatal(err)
			}
			if _, err := unix.FcntlInt(uintptr(sp[1]), unix.F_SETFD, 0); err != nil {
				t.Fatal(err)
			}
			recv := compileC(t, t.TempDir(), "ringrecv", ringRecvSource)
			ws := t.TempDir()
			makeTraceeWorkspaceAccessible(recv)
			argv := []string{recv, strconv.Itoa(sp[1])}
			if efault {
				argv = append(argv, "efault")
			}
			rc, err := runIOChannelTraced(t, ws, argv)
			if err != nil || rc.ExitCode != 0 {
				t.Fatalf("ringrecv exit %d (%v): %s", rc.ExitCode, err, rc.Stderr)
			}
			want := "received="
			if efault {
				want = "recvmsg=-1 errno=" + strconv.Itoa(int(unix.EFAULT))
			}
			if !strings.HasPrefix(rc.Stdout, want) {
				t.Fatalf("ringrecv printed %q, want %q", rc.Stdout, want)
			}
			if d := rc.Summary.Diagnostics; d.PtraceIOUringUntraced == 0 {
				t.Errorf("a ring received over a socket left untraced=%d, want it counted", d.PtraceIOUringUntraced)
			}
		})
	}
	t.Run("ring-taken-with-pidfd-getfd-is-counted", func(t *testing.T) {
		t.Setenv(EnvVarPtraceIOUring, "")
		var params ioURingParams
		r, _, e := unix.Syscall(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&params)), 0) //nolint:gosec // G103: the kernel writes the params
		if e != 0 {
			t.Skipf("io_uring_setup in the test process: %v", e)
		}
		ring := int(r)
		t.Cleanup(func() { _ = unix.Close(ring) })
		if _, err := unix.FcntlInt(uintptr(ring), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			t.Fatal(err)
		}
		getfd := compileC(t, t.TempDir(), "ringgetfd", ringGetfdSource)
		ws := t.TempDir()
		makeTraceeWorkspaceAccessible(getfd)
		rc, err := runIOChannelTraced(t, ws, []string{getfd, strconv.Itoa(os.Getpid()), strconv.Itoa(ring)})
		if err != nil {
			t.Fatalf("attest: %v", err)
		}
		if rc.ExitCode == 77 {
			t.Skipf("pidfd_getfd refused here: %s", firstLine(rc.Stderr))
		}
		if rc.ExitCode != 0 {
			t.Fatalf("ringgetfd exit %d: %s", rc.ExitCode, rc.Stderr)
		}
		if d := rc.Summary.Diagnostics; d.PtraceIOUringUntraced == 0 {
			t.Errorf("a ring taken with pidfd_getfd left untraced=%d, want it counted", d.PtraceIOUringUntraced)
		}
	})
}

// The descriptor table is read after a descriptor-passing call returns, and a
// task sharing it can close or replace the received ring first. Any such
// mutation entered during the call, or already in flight at its entry, makes
// the call count; so does a table that cannot be read (Codex on #15652).
func TestPtraceDescriptorPassingCountsWhenTheTableMayHaveChanged(t *testing.T) {
	self := os.Getpid() // holds no io_uring instance in this test
	const sibling = 1 << 30
	newCtx := func() *ptraceContext {
		return &ptraceContext{threadGroup: map[int]int{self: self, sibling: self}}
	}
	exit := func(p *ptraceContext) bool {
		before := p.ioUringUntraced
		p.passExit(self)
		return p.ioUringUntraced > before
	}

	p := newCtx()
	p.notePassEntry(self)
	if exit(p) {
		t.Error("a call with no table change and no ring held was counted")
	}

	p = newCtx()
	p.notePassEntry(self)
	p.noteFDMutation(sibling, fdRange{lo: 3, hi: 3}) // a sibling's close entered mid-call
	if !exit(p) {
		t.Error("a sibling's close during the call was not counted")
	}

	p = newCtx()
	p.noteFDMutation(sibling, fdRange{lo: 0, hi: ^uint64(0)}) // close_range already in flight
	p.notePassEntry(self)
	if !exit(p) {
		t.Error("a mutation in flight at the call's entry was not counted")
	}

	if p := newCtx(); !p.passMayHaveLandedARing(self, false, false) {
		t.Error("an exit with no entry seen was not counted")
	}

	p = newCtx()
	p.countInheritedRings(1 << 30) // no such process: its table is unreadable
	if p.ioUringUntraced != 1 {
		t.Errorf("an unreadable table at attach counted %d, want 1", p.ioUringUntraced)
	}
}
