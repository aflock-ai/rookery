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
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// foreignABIProgram builds a static program with no libc from the body of
// its _start, in assembly: the test decides every syscall it makes.
func foreignABIProgram(t *testing.T, name, asm string) string {
	t.Helper()
	bin := compileCWithFlags(t, t.TempDir(), name, "void _start(void) {\n    __asm__("+asm+");\n}\n", []string{"-nostdlib", "-static"})
	makeTraceeWorkspaceAccessible(bin)
	return bin
}

// skipWithoutIA32 skips unless this kernel runs an int 0x80 syscall from a
// 64-bit process, found by running one untraced. With that established a
// test requires its traced program to behave, and a tracer that breaks the
// program is a failure, not a skip.
func skipWithoutIA32(t *testing.T) {
	t.Helper()
	// Exit 0 only when the ia32 getpid returned a pid.
	bin := foreignABIProgram(t, "ia32probe", `"mov $20, %eax\n int $0x80\n" /* ia32 getpid */
            "mov $1, %edi\n cmp $0, %eax\n jle 1f\n xor %edi, %edi\n"
            "1: mov $60, %eax\n syscall\n"`)
	if out, err := exec.Command(bin).CombinedOutput(); err != nil {
		t.Skipf("this kernel does not run int 0x80 from a 64-bit process (%v %s)", err, out)
	}
	// The tracer tells a foreign call from the kernel's report, which a
	// kernel before 5.3 does not make.
	if !kernelAtLeast(t, 5, 3) {
		t.Skip("this kernel has no PTRACE_GET_SYSCALL_INFO (before Linux 5.3)")
	}
}

// tracedForeign runs bin under the ptrace tracer.
func tracedForeign(t *testing.T, bin string) *CommandRun {
	t.Helper()
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	t.Setenv(EnvVarPtraceIOUring, "")
	t.Setenv(EnvVarPtraceOpenat2, "")
	ws, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	makeChainTraversable(ws)
	rc, err := runIOChannelTraced(t, ws, []string{bin})
	if err != nil {
		t.Fatalf("attest: %v", err)
	}
	if rc.Summary == nil {
		t.Fatal("no summary")
	}
	return rc
}

// exitNative ends the program with the code in edi's place, natively.
const exitNative = `"mov $60, %eax\n syscall\n"`

// An ia32 rt_sigprocmask is syscall 175, which is init_module in the x86_64
// table. Read as a native call it was recorded as an attempt to load a kernel
// module, in signed evidence, for a program that changed its signal mask. A
// call the kernel reports as another ABI's reaches no native handler, and is
// counted as an event the trace did not record.
func TestAnIA32SyscallIsNotRecordedAsTheNativeCallWithItsNumber(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutIA32(t)
	// rt_sigprocmask(SIG_BLOCK, NULL, NULL, 8) through int 0x80, twice.
	bin := foreignABIProgram(t, "sigmask80", `"mov $2, %r12d\n"
            "1: mov $175, %eax\n xor %ebx, %ebx\n xor %ecx, %ecx\n xor %edx, %edx\n mov $8, %esi\n int $0x80\n"
            "mov %eax, %edi\n cmp $0, %eax\n jne 2f\n"
            "dec %r12d\n jnz 1b\n"
            "2: " `+exitNative)
	rc := tracedForeign(t, bin)
	if rc.ExitCode != 0 {
		t.Fatalf("exit %d: the traced ia32 rt_sigprocmask did not return 0", rc.ExitCode)
	}
	for _, pi := range rc.Processes {
		for _, e := range pi.SyscallEvents {
			t.Errorf("syscall event %q (%s) for a program that only changed its signal mask", e.Syscall, e.Detail)
		}
	}
	if got := rc.Summary.Diagnostics.PtraceSyscallStopsLost; got != 2 {
		t.Errorf("ptraceSyscallStopsLost = %d, want the 2 ia32 calls the tracer did not decode", got)
	}
	if rc.Summary.Coverage.Complete {
		t.Error("the trace is complete though it holds calls the tracer could not decode")
	}
}

// What the tracer refuses stays refused through another ABI, from the number
// the kernel reports: io_uring and openat2 have the same numbers in ia32 and
// x32 as in x86_64. Each program exits 0 only when its call returned ENOSYS.
func TestRefusalsHoldThroughAnotherABI(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutIA32(t)
	const enosysOrOne = `"mov $1, %edi\n cmp $-38, %eax\n jne 1f\n xor %edi, %edi\n 1: " ` + exitNative
	for _, c := range []struct {
		name, asm       string
		uring, openat2s uint64
	}{
		{"ia32 io_uring_setup", `"mov $425, %eax\n xor %ebx, %ebx\n xor %ecx, %ecx\n int $0x80\n" ` + enosysOrOne, 1, 0},
		{"ia32 io_uring_enter", `"mov $426, %eax\n mov $-1, %ebx\n xor %ecx, %ecx\n xor %edx, %edx\n xor %esi, %esi\n int $0x80\n" ` + enosysOrOne, 1, 0},
		{"ia32 openat2", `"mov $437, %eax\n mov $-100, %ebx\n xor %ecx, %ecx\n xor %edx, %edx\n xor %esi, %esi\n int $0x80\n" ` + enosysOrOne, 0, 1},
		// The x32 bit with 425. A kernel without x32 answers ENOSYS itself;
		// the count shows the tracer refused it and did not leave it to that.
		{"x32 io_uring_setup", `"mov $0x400001a9, %eax\n xor %edi, %edi\n xor %esi, %esi\n syscall\n" ` + enosysOrOne, 1, 0},
		{"x32 openat2", `"mov $0x400001b5, %eax\n mov $-100, %edi\n xor %esi, %esi\n xor %edx, %edx\n xor %r10d, %r10d\n syscall\n" ` + enosysOrOne, 0, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			rc := tracedForeign(t, foreignABIProgram(t, "refuse", c.asm))
			d := rc.Summary.Diagnostics
			if rc.ExitCode != 0 || d.PtraceIOUringDenied != c.uring || d.PtraceOpenat2Refused != c.openat2s {
				t.Fatalf("exit %d (0 is ENOSYS), ptraceIoUringDenied %d, ptraceOpenat2Refused %d; want 0, %d, %d",
					rc.ExitCode, d.PtraceIOUringDenied, d.PtraceOpenat2Refused, c.uring, c.openat2s)
			}
			if d.PtraceSyscallStopsLost != 1 {
				t.Errorf("ptraceSyscallStopsLost = %d, want the 1 foreign call", d.PtraceSyscallStopsLost)
			}
		})
	}
}

// The ABI is the kernel's report, never the registers: a 64-bit code segment
// says nothing about int 0x80, and x32 shares x86_64's audit arch.
func TestForeignSyscallInfo(t *testing.T) {
	for _, c := range []struct {
		name string
		info syscallStopInfo
		want bool
	}{
		{"x86_64 openat", syscallStopInfo{arch: unix.AUDIT_ARCH_X86_64, nr: unix.SYS_OPENAT}, false},
		{"x86_64 init_module", syscallStopInfo{arch: unix.AUDIT_ARCH_X86_64, nr: 175}, false},
		{"ia32 rt_sigprocmask", syscallStopInfo{arch: unix.AUDIT_ARCH_I386, nr: 175}, true},
		{"ia32 io_uring_setup", syscallStopInfo{arch: unix.AUDIT_ARCH_I386, nr: 425}, true},
		{"x32 getpid", syscallStopInfo{arch: unix.AUDIT_ARCH_X86_64, nr: x32SyscallBit | 39}, true},
		{"the x32 table's own execve", syscallStopInfo{arch: unix.AUDIT_ARCH_X86_64, nr: 520}, true},
		{"just below the x32 table", syscallStopInfo{arch: unix.AUDIT_ARCH_X86_64, nr: 511}, false},
		{"just above the x32 table", syscallStopInfo{arch: unix.AUDIT_ARCH_X86_64, nr: 548}, false},
		{"an arch that is not this tracer's", syscallStopInfo{arch: unix.AUDIT_ARCH_AARCH64, nr: 56}, true},
	} {
		if got := foreignSyscallInfo(c.info); got != c.want {
			t.Errorf("%s: foreign = %v, want %v", c.name, got, c.want)
		}
	}
	// With no report (a kernel before 5.3) nothing is known to be foreign.
	p := &ptraceContext{stopInfo: syscallStopInfo{arch: unix.AUDIT_ARCH_I386}}
	if p.foreignSyscallEntry() {
		t.Error("a stop with no kernel report was taken for a foreign one")
	}
}
