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

//go:build linux && amd64

package commandrun

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// onTracerThread runs fn on a goroutine locked to one OS thread for good: a
// ptrace tracee answers only the thread that forked it, and a test that puts
// a seccomp filter on its own thread must not hand that thread back.
func onTracerThread(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		fn()
	}()
	<-done
}

// startHeldRoot starts argv under PTRACE_TRACEME and returns a context whose
// root is held at its post-exec stop with the trace's options set, as
// runTrace holds it when it installs the filter. Call it on a tracer thread.
func startHeldRoot(t *testing.T, argv ...string) *ptraceContext {
	t.Helper()
	return startHeldRootTo(t, nil, argv...)
}

// startHeldRootTo is startHeldRoot with the root's stdout sent to a file.
func startHeldRootTo(t *testing.T, stdout *os.File, argv ...string) *ptraceContext {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	if stdout != nil {
		cmd.Stdout = stdout
	}
	cmd.SysProcAttr = &unix.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %v: %v", argv, err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		// Through the process handle, not the number: the test reaps the
		// root itself with wait4, and the number may be another process's
		// by now.
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	var st unix.WaitStatus
	if _, err := unix.Wait4(pid, &st, 0, nil); err != nil || !st.Stopped() {
		t.Fatalf("the root is not held at its post-exec stop: %v, status %#x", err, uint32(st))
	}
	if err := unix.PtraceSetOptions(pid, ptraceBaseOptions); err != nil {
		t.Fatal(err)
	}
	return &ptraceContext{parentPid: pid}
}

func procFile(t *testing.T, pid int, name string) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func statusLine(t *testing.T, pid int, key string) string {
	t.Helper()
	for _, l := range strings.Split(procFile(t, pid, "status"), "\n") {
		if v, ok := strings.CutPrefix(l, key+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// nextStop resumes the root with PTRACE_SYSCALL or PTRACE_CONT and returns
// its next report.
func resumeAndWait(t *testing.T, pid int, cont bool) unix.WaitStatus {
	t.Helper()
	resume := unix.PtraceSyscall
	if cont {
		resume = unix.PtraceCont
	}
	if err := resume(pid, 0); err != nil {
		t.Fatal(err)
	}
	var st unix.WaitStatus
	if _, err := unix.Wait4(pid, &st, unix.WALL, nil); err != nil {
		t.Fatal(err)
	}
	return st
}

// requireRewoundExactly resumes a rewound root to its next syscall stop and
// holds it to the entry the installer interrupted: the same syscall, entered
// from the same instruction, with every register as it was. The program
// cannot tell the install happened.
func requireRewoundExactly(t *testing.T, pid int, got seccompInstall) {
	t.Helper()
	if got.state != seccompRootRewound {
		t.Fatalf("root state = %d, want rewound", got.state)
	}
	st := resumeAndWait(t, pid, false)
	if !st.Stopped() || st.StopSignal() != unix.SIGTRAP|unix.PTRACE_EVENT_STOP {
		t.Fatalf("after the install the root's next report is %#x, want a syscall stop", uint32(st))
	}
	if op, err := ptraceSyscallInfoOp(pid); err != nil || op != unix.PTRACE_SYSCALL_INFO_ENTRY {
		t.Fatalf("after the install the root's next syscall stop has op %d (%v), want an entry", op, err)
	}
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(pid, &regs); err != nil {
		t.Fatal(err)
	}
	if regs != got.entry {
		t.Fatalf("the root re-entered its first syscall with other registers:\n got %+v\nwant %+v", regs, got.entry)
	}
}

// runToExit resumes the root until it ends and returns its exit code and the
// numbers of the syscalls that stopped at PTRACE_EVENT_SECCOMP on the way.
func runToExit(t *testing.T, pid int, cont bool) (code int, trapped []uint64) {
	t.Helper()
	for {
		st := resumeAndWait(t, pid, cont)
		switch {
		case st.Exited():
			return st.ExitStatus(), trapped
		case st.Signaled():
			return 128 + int(st.Signal()), trapped
		case st.Stopped() && st.StopSignal() == unix.SIGTRAP && st.TrapCause() == unix.PTRACE_EVENT_SECCOMP:
			var regs unix.PtraceRegs
			if err := unix.PtraceGetRegs(pid, &regs); err != nil {
				t.Fatal(err)
			}
			trapped = append(trapped, regs.Orig_rax)
		}
	}
}

func skipWithoutSeccompInstall(t *testing.T) {
	t.Helper()
	if n, ok := seccompFilterCount(os.Getpid()); !ok || n != 0 {
		t.Skipf("this test needs Seccomp_filters (Linux 5.9+) and a test process under no seccomp filter (count %d, readable %v)", n, ok)
	}
}

// The install puts exactly one filter on the root, leaves its address space
// and registers as they were, and from then on only the syscalls on the trap
// list stop, at PTRACE_EVENT_SECCOMP.
func TestSeccompInstallPutsTheFilterOnTheRootAndNothingElse(t *testing.T) {
	skipWithoutSeccompInstall(t)
	onTracerThread(t, func() {
		p := startHeldRoot(t, "/bin/true")
		pid := p.parentPid
		maps := procFile(t, pid, "maps")
		got, err := (&seccompInstaller{p: p}).install()
		if err != nil {
			t.Fatal(err)
		}
		if !got.installed {
			t.Fatalf("not installed: %s", got.reason)
		}
		if n := statusLine(t, pid, "Seccomp_filters"); n != "1" {
			t.Errorf("Seccomp_filters = %s after the install, want 1", n)
		}
		if after := procFile(t, pid, "maps"); after != maps {
			t.Errorf("the install changed the root's address space:\nbefore:\n%s\nafter:\n%s", maps, after)
		}
		requireRewoundExactly(t, pid, got)
		code, trapped := runToExit(t, pid, true)
		if code != 0 {
			t.Fatalf("/bin/true exited %d under the filter", code)
		}
		if len(trapped) == 0 {
			t.Fatal("no syscall stopped at PTRACE_EVENT_SECCOMP: the filter traps nothing, or PTRACE_O_TRACESECCOMP is not set")
		}
		list := map[uint64]bool{}
		for _, s := range ptraceTrapSyscalls() {
			list[s.nr] = true
		}
		opened := false
		for _, nr := range trapped {
			if !list[nr] {
				t.Errorf("syscall %d stopped at PTRACE_EVENT_SECCOMP but is not on the trap list", nr)
			}
			opened = opened || nr == unix.SYS_OPENAT
		}
		if !opened {
			t.Errorf("no openat stopped, and the loader opens libc: trapped %v", trapped)
		}
	})
}

// Each step that can fail leaves the root with no filter, its address space
// and registers as they were, and running normally on the per-syscall path.
func TestSeccompInstallFallsBackWhenAStepFails(t *testing.T) {
	skipWithoutSeccompInstall(t)
	const noSuchSyscall = 1023
	for _, c := range []struct {
		name   string
		break_ uint64
		reason string
	}{
		{"the scratch mapping", unix.SYS_MMAP, "could not map scratch memory"},
		{"the filter", unix.SYS_SECCOMP, "seccomp(SECCOMP_SET_MODE_FILTER) failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			onTracerThread(t, func() {
				p := startHeldRoot(t, "/bin/true")
				pid := p.parentPid
				maps := procFile(t, pid, "maps")
				nnp := statusLine(t, pid, "NoNewPrivs")
				in := &seccompInstaller{p: p, nrFor: func(nr uint64) uint64 {
					if nr == c.break_ {
						return noSuchSyscall
					}
					return nr
				}}
				got, err := in.install()
				if err != nil {
					t.Fatal(err)
				}
				if got.installed || !strings.Contains(got.reason, c.reason) {
					t.Fatalf("installed=%v reason=%q, want not installed for %q", got.installed, got.reason, c.reason)
				}
				if n := statusLine(t, pid, "Seccomp_filters"); n != "0" {
					t.Errorf("Seccomp_filters = %s after a failed install, want 0", n)
				}
				if after := procFile(t, pid, "maps"); after != maps {
					t.Errorf("a failed install changed the root's address space:\nbefore:\n%s\nafter:\n%s", maps, after)
				}
				if c.break_ == unix.SYS_MMAP {
					if after := statusLine(t, pid, "NoNewPrivs"); after != nnp {
						t.Errorf("NoNewPrivs went from %s to %s though the install stopped before seccomp(2)", nnp, after)
					}
				}
				requireRewoundExactly(t, pid, got)
				// PTRACE_O_TRACESECCOMP is off again: nothing stops at a seccomp event.
				code, trapped := runToExit(t, pid, false)
				if code != 0 || len(trapped) != 0 {
					t.Fatalf("/bin/true exited %d with %d seccomp stops after a failed install, want 0 and none", code, len(trapped))
				}
			})
		})
	}
}

// ownTraceSource installs a filter of the program's own that answers getppid
// and mkdir with SECCOMP_RET_TRACE, then calls both. With no tracer listening
// for seccomp events the kernel fails such a syscall with ENOSYS.
const ownTraceSource = `
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(int argc, char **argv) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mkdir, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = { sizeof f / sizeof f[0], f };
    if (argc < 2 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 2;
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) != 0) { perror("seccomp"); return 3; }
    long a = syscall(SYS_getppid);
    int ea = a < 0 ? errno : 0;
    long b = syscall(SYS_mkdir, argv[1], 0755);
    int eb = b < 0 ? errno : 0;
    printf("getppid=%d mkdir=%d\n", ea, eb);
    return 0;
}
`

// After an install that failed at seccomp(2), PTRACE_O_TRACESECCOMP is off
// again. A filter of the program's own that returns SECCOMP_RET_TRACE shows
// it: with the option left on, its syscalls would stop at the tracer and,
// resumed, run; with it off the kernel fails them with ENOSYS, as it does
// for a tracer that never asked for seccomp events.
func TestSeccompInstallFallbackTakesTheSeccompOptionOffAgain(t *testing.T) {
	skipWithoutSeccompInstall(t)
	dir := t.TempDir()
	prog := compileC(t, dir, "owntrace", ownTraceSource)
	out, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	made := filepath.Join(dir, "made")
	onTracerThread(t, func() {
		p := startHeldRootTo(t, out, prog, made)
		in := &seccompInstaller{p: p, nrFor: func(nr uint64) uint64 {
			if nr == unix.SYS_SECCOMP {
				return 1023 // no such syscall
			}
			return nr
		}}
		got, err := in.install()
		if err != nil {
			t.Fatal(err)
		}
		if got.installed || got.state != seccompRootRewound {
			t.Fatalf("installed=%v state=%d, want a failed install and a rewound root", got.installed, got.state)
		}
		code, trapped := runToExit(t, p.parentPid, false)
		if code != 0 || len(trapped) != 0 {
			t.Fatalf("exit %d with %d seccomp stops at the tracer, want 0 and none", code, len(trapped))
		}
	})
	b, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "getppid=38 mkdir=38\n" {
		t.Fatalf("the program printed %q, want both syscalls its own filter traps refused with ENOSYS", b)
	}
	if _, err := os.Stat(made); !os.IsNotExist(err) {
		t.Fatalf("the mkdir the program's own filter trapped ran: stat %v", err)
	}
}

// A command that already runs under a seccomp filter is not touched: that
// filter can outrank the tracer's, so the per-syscall path is kept.
func TestSeccompInstallLeavesACommandUnderAnotherFilterAlone(t *testing.T) {
	own, ok := seccompFilterCount(os.Getpid())
	if !ok {
		t.Skip("this kernel does not report Seccomp_filters (Linux 5.9+)")
	}
	want := own + 1 // whatever this process inherited, and the one added below
	onTracerThread(t, func() {
		// An allow-everything filter on this thread, which the root inherits
		// through the fork. The thread is never reused (onTracerThread).
		allow := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}}
		fprog := unix.SockFprog{Len: 1, Filter: &allow[0]}
		if _, _, e := unix.RawSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
			t.Skipf("prctl(PR_SET_NO_NEW_PRIVS): %v", e)
		}
		if _, _, e := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&fprog))); e != 0 {
			t.Skipf("cannot install a seccomp filter here: %v", e)
		}
		runtime.KeepAlive(allow)
		p := startHeldRoot(t, "/bin/true")
		pid := p.parentPid
		got, err := (&seccompInstaller{p: p}).install()
		if err != nil {
			t.Fatal(err)
		}
		if got.installed || got.state != seccompRootUntouched || !strings.Contains(got.reason, fmt.Sprintf("already runs under %d seccomp filter", want)) {
			t.Fatalf("installed=%v state=%d reason=%q, want an untouched root and the inherited filter named", got.installed, got.state, got.reason)
		}
		if n := statusLine(t, pid, "Seccomp_filters"); n != fmt.Sprint(want) {
			t.Errorf("Seccomp_filters = %s, want only the inherited %d", n, want)
		}
		if code, trapped := runToExit(t, pid, false); code != 0 || len(trapped) != 0 {
			t.Fatalf("/bin/true exited %d with %d seccomp stops, want 0 and none", code, len(trapped))
		}
	})
}

// A program that raises SIGTRAP itself before its first syscall (int3) dies
// of it, as it does untraced. The installer waits through that stop, and a
// tracer that swallowed every SIGTRAP there would let the program run on and
// be attested as a success.
func TestSeccompInstallDeliversTheProgramsOwnSigtrap(t *testing.T) {
	skipWithoutSeccompInstall(t)
	prog := compileCWithFlags(t, t.TempDir(), "int3",
		// Past the int3 it exits 1: a tracer that swallowed the trap fails the test at once.
		`void _start(void) { __asm__("int3\n mov $60, %eax\n mov $1, %edi\n syscall\n"); }`, []string{"-nostdlib", "-static"})
	onTracerThread(t, func() {
		p := startHeldRoot(t, prog)
		got, err := (&seccompInstaller{p: p}).install()
		if err != nil {
			t.Fatal(err)
		}
		if got.installed || got.state != seccompRootGone || p.exitCode != 128+int(unix.SIGTRAP) {
			t.Fatalf("installed=%v state=%d exit=%d, want the root dead of SIGTRAP (%d)", got.installed, got.state, p.exitCode, 128+int(unix.SIGTRAP))
		}
	})
}

// A first syscall entered through int 0x80 is an ia32 one whatever the
// process is: its number and registers are not x86_64's, and the instruction
// is not the one the rewind steps over. Nothing is injected, and the root is
// left at that entry for the caller to handle.
func TestSeccompInstallInjectsNothingIntoAForeignEntry(t *testing.T) {
	skipWithoutSeccompInstall(t)
	prog := compileCWithFlags(t, t.TempDir(), "int80", `
void _start(void) {
    __asm__("mov $20, %eax\n int $0x80\n" /* ia32 getpid */
            "mov $60, %eax\n xor %edi, %edi\n syscall\n");
}`, []string{"-nostdlib", "-static"})
	onTracerThread(t, func() {
		p := startHeldRoot(t, prog)
		pid := p.parentPid
		got, err := (&seccompInstaller{p: p}).install()
		if err != nil {
			t.Fatal(err)
		}
		if got.state == seccompRootGone {
			t.Skipf("int 0x80 killed the program (exit %d): this kernel has no ia32 emulation", p.exitCode)
		}
		if got.installed || got.state != seccompRootAtEntry || !strings.Contains(got.reason, "not a native x86_64") {
			t.Fatalf("installed=%v state=%d reason=%q, want the root left at its foreign entry", got.installed, got.state, got.reason)
		}
		var regs unix.PtraceRegs
		if err := unix.PtraceGetRegs(pid, &regs); err != nil {
			t.Fatal(err)
		}
		if regs != got.entry {
			t.Fatal("the root's registers at the foreign entry were changed")
		}
		if n := statusLine(t, pid, "Seccomp_filters"); n != "0" {
			t.Errorf("Seccomp_filters = %s, want 0", n)
		}
		if code, _ := runToExit(t, pid, false); code != 0 {
			t.Fatalf("the program exited %d, want 0", code)
		}
	})
}

func TestParseSeccompFilters(t *testing.T) {
	for _, c := range []struct {
		status string
		n      int
		ok     bool
	}{
		{"Name:\tx\nSeccomp:\t2\nSeccomp_filters:\t3\n", 3, true},
		{"Seccomp_filters:\t0\n", 0, true},
		{"Name:\tx\nSeccomp:\t0\n", 0, false}, // before Linux 5.9
		{"Seccomp_filters:\tmany\n", 0, false},
		{"Seccomp_filters:\t-1\n", -1, false},
	} {
		if n, ok := parseSeccompFilters(c.status); ok != c.ok || (ok && n != c.n) {
			t.Errorf("parseSeccompFilters(%q) = %d, %v; want %d, %v", c.status, n, ok, c.n, c.ok)
		}
	}
}
