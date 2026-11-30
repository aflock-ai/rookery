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
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The ptrace tracer's seccomp filter: the install (#13388).
//
// The filter (tracing_seccomp_filter_linux.go) is put on the root tracee from
// outside, over ptrace, before the program has made a syscall: c.Path and argv
// are untouched, so the program record and the exec guard see the command
// that was asked for. The tracer takes the root to its first syscall-entry
// stop and has it run, in place of that syscall, an mmap of scratch memory,
// seccomp(SECCOMP_SET_MODE_FILTER) on the program written there, and a munmap,
// then rewinds it onto the syscall instruction so the original syscall runs
// again. The filter image goes only into memory the tracer mapped and removes:
// any address borrowed from the program (stack below its stack pointer, a
// page it protected) can be live data of a program that set up its own stack.
//
// Every way the install can fail leaves the root on the per-syscall path,
// which observes the same set, with the reason. x86_64 only.

// seccompRootState is where a seccompInstaller left the stopped root.
type seccompRootState int

const (
	// seccompRootUntouched: at its post-exec stop, as the installer found it.
	seccompRootUntouched seccompRootState = iota
	// seccompRootAtEntry: at the entry stop of its first syscall, which
	// nothing has handled yet and nothing was injected into.
	seccompRootAtEntry
	// seccompRootRewound: at the exit stop of an injected syscall, with the
	// registers of its first syscall's entry put back and the instruction
	// pointer on that syscall instruction. Resumed, it enters the syscall
	// again.
	seccompRootRewound
	// seccompRootGone: it exited or was killed during the install; its exit
	// code is in ptraceContext.exitCode.
	seccompRootGone
)

// seccompInstall is the outcome of one install attempt.
type seccompInstall struct {
	// installed: the root carries the filter and PTRACE_O_TRACESECCOMP is
	// set, so a trapped syscall stops at PTRACE_EVENT_SECCOMP.
	installed bool
	// reason says why not, when it is not.
	reason string
	state  seccompRootState
	// entry is the root's registers at its first syscall's entry stop, in
	// every state but seccompRootUntouched.
	entry unix.PtraceRegs
}

// seccompInstaller installs the filter on a root held at its post-exec stop
// with ptraceBaseOptions set and no other tracee in existence.
type seccompInstaller struct {
	p *ptraceContext
	// nrFor, when set (tests only), replaces the number of a syscall the
	// installer injects, to make that step fail on a kernel where it works.
	nrFor func(nr uint64) uint64
	// atEntry: the last syscall stop was an entry.
	atEntry bool
}

// seccompPageSize is the scratch mapping's granularity; the kernel rounds an
// mmap length up to a page itself, and 4 KiB is the smallest x86_64 page.
const seccompPageSize = 4096

func (in *seccompInstaller) install() (seccompInstall, error) {
	pid := in.p.parentPid
	no := func(state seccompRootState, entry unix.PtraceRegs, reason string) (seccompInstall, error) {
		return seccompInstall{reason: reason, state: state, entry: entry}, nil
	}
	if reason := seccompPrecheck(pid); reason != "" {
		return no(seccompRootUntouched, unix.PtraceRegs{}, reason)
	}
	prog, err := buildSeccompFilter(unix.AUDIT_ARCH_X86_64, true, ptraceTrapSyscalls())
	if err != nil {
		return no(seccompRootUntouched, unix.PtraceRegs{}, err.Error())
	}

	if err := unix.PtraceSyscall(pid, 0); err != nil {
		return seccompInstall{}, err
	}
	if gone, err := in.waitSyscallStop(); gone || err != nil {
		return seccompInstall{state: seccompRootGone, reason: "the traced command ended before its first syscall"}, err
	}
	var entry unix.PtraceRegs
	if err := unix.PtraceGetRegs(pid, &entry); err != nil {
		return seccompInstall{}, err
	}
	// The injected numbers are x86_64's and the rewind steps back over a
	// 2-byte syscall instruction, so the entry must be exactly that: a
	// 64-bit process can enter through int 0x80, with ia32 numbers and
	// argument registers, and the kernel says which entry it took.
	if reason := nativeSyscallEntry(pid, entry); reason != "" {
		return no(seccompRootAtEntry, entry, reason)
	}

	// From here the root runs injected syscalls, and every return rewinds it.
	rewound := func(installed bool, reason string) (seccompInstall, error) {
		regs := entry
		rewindSyscall(&regs, entry.Orig_rax)
		if err := unix.PtraceSetRegs(pid, &regs); err != nil {
			return seccompInstall{}, err
		}
		return seccompInstall{installed: installed, reason: reason, state: seccompRootRewound, entry: entry}, nil
	}
	gone := func(err error) (seccompInstall, error) {
		return seccompInstall{state: seccompRootGone, entry: entry, reason: "the traced command ended during the install"}, err
	}

	image := seccompFilterImage(prog, 0)
	size := (uint64(len(image)) + seccompPageSize - 1) &^ (seccompPageSize - 1)
	addr, done, err := in.call(entry, true, unix.SYS_MMAP, [6]uint64{
		0, size, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, ^uint64(0), 0,
	})
	if done || err != nil {
		return gone(err)
	}
	if addr < 0 && addr >= -4095 {
		return rewound(false, fmt.Sprintf("could not map scratch memory for the filter in the traced command (mmap: %v)", unix.Errno(-addr)))
	}
	scratch := uint64(addr) //nolint:gosec // G115: a mapping's address, checked not to be an errno
	// The scratch mapping is removed on every path from here, before the
	// program runs. A munmap that fails leaves a page the program never
	// asked for, which is said in the reason.
	unmap := func(reason string) (string, bool, error) {
		r, done, err := in.call(entry, false, unix.SYS_MUNMAP, [6]uint64{scratch, size})
		if err == nil && !done && r != 0 {
			reason = strings.TrimPrefix(reason+fmt.Sprintf("; the filter's scratch page at %#x could not be unmapped (%v) and stays in the traced command", scratch, unix.Errno(-r)), "; ")
		}
		return reason, done, err
	}
	fail := func(reason string) (seccompInstall, error) {
		reason, done, err := unmap(reason)
		if done || err != nil {
			return gone(err)
		}
		if err := unix.PtraceSetOptions(pid, ptraceBaseOptions); err != nil {
			return seccompInstall{}, err
		}
		return rewound(false, reason)
	}
	if _, err := unix.PtracePokeData(pid, uintptr(scratch), seccompFilterImage(prog, scratch)); err != nil {
		return fail("writing the filter into the scratch mapping: " + err.Error())
	}

	// PTRACE_O_TRACESECCOMP goes on before the filter and comes off on every
	// path that does not install it: with the filter and without the option
	// a trapped syscall fails with ENOSYS, and with the option and without
	// the filter a SECCOMP_RET_TRACE of the program's own filter, which the
	// kernel answers with ENOSYS, would stop at the tracer and run.
	if err := unix.PtraceSetOptions(pid, ptraceBaseOptions|unix.PTRACE_O_TRACESECCOMP); err != nil {
		return fail("setting PTRACE_O_TRACESECCOMP: " + err.Error())
	}
	set := [6]uint64{unix.SECCOMP_SET_MODE_FILTER, 0, scratch}
	ret, done, err := in.call(entry, false, unix.SYS_SECCOMP, set)
	if done || err != nil {
		return gone(err)
	}
	nnp := ""
	if ret == -int64(unix.EACCES) {
		// Without CAP_SYS_ADMIN the kernel takes a filter only from a task
		// with no_new_privs set, which cannot be cleared again.
		var r int64
		r, done, err = in.call(entry, false, unix.SYS_PRCTL, [6]uint64{unix.PR_SET_NO_NEW_PRIVS, 1})
		if done || err != nil {
			return gone(err)
		}
		if r != 0 {
			return fail(fmt.Sprintf("prctl(PR_SET_NO_NEW_PRIVS) failed: %v", unix.Errno(-r)))
		}
		nnp = "; no_new_privs was set for the install and stays set"
		ret, done, err = in.call(entry, false, unix.SYS_SECCOMP, set)
		if done || err != nil {
			return gone(err)
		}
	}
	if ret != 0 {
		return fail(fmt.Sprintf("seccomp(SECCOMP_SET_MODE_FILTER) failed: %v%s", unix.Errno(-ret), nnp))
	}
	reason, done, err := unmap("")
	if done || err != nil {
		return gone(err)
	}
	// The return value alone does not prove the install: the kernel must
	// report exactly this one filter on the command. A filter that is on and
	// cannot be confirmed cannot be taken off either, so the trace cannot go
	// on in either mode.
	if n, ok := seccompFilterCount(pid); !ok || n != 1 {
		return seccompInstall{}, fmt.Errorf("ptrace: seccomp(2) reported the tracer's filter installed, but the kernel reports %d filter(s) on the traced command (readable: %v)", n, ok)
	}
	return rewound(true, reason)
}

// seccompPrecheck is every reason not to attempt the install that can be read
// without moving the root; "" when there is none.
func seccompPrecheck(pid int) string {
	// PTRACE_GET_SYSCALL_INFO (Linux 5.3) is how the install tells which
	// syscall entry the root is at. At a stop that is no syscall stop a
	// kernel that has it answers with op NONE; one that does not, EIO.
	if _, err := ptraceSyscallInfoOp(pid); err != nil {
		return fmt.Sprintf("the kernel does not report syscall entries (PTRACE_GET_SYSCALL_INFO, Linux 5.3+: %v)", err)
	}
	if avail, err := os.ReadFile("/proc/sys/kernel/seccomp/actions_avail"); err != nil || !strings.Contains(" "+strings.TrimSpace(string(avail))+" ", " trace ") {
		return "the kernel does not offer SECCOMP_RET_TRACE (/proc/sys/kernel/seccomp/actions_avail)"
	}
	n, ok := seccompFilterCount(pid)
	if !ok {
		return "the kernel does not report Seccomp_filters (Linux 5.9+), so an install could not be confirmed"
	}
	// A filter already on the command (a container runtime's profile,
	// inherited through cilock) can answer a syscall with an action that
	// outranks SECCOMP_RET_TRACE, and the tracer's filter would never see
	// it. The per-syscall path stops before any filter runs.
	if n != 0 {
		return fmt.Sprintf("the traced command already runs under %d seccomp filter(s), which can outrank the tracer's", n)
	}
	return ""
}

// seccompFilterCount is the Seccomp_filters line of /proc/<pid>/status: how
// many filters the task runs under, inherited ones included (Linux 5.9+).
func seccompFilterCount(pid int) (int, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}
	return parseSeccompFilters(string(b))
}

func parseSeccompFilters(status string) (int, bool) {
	for _, line := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(line, "Seccomp_filters:"); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			return n, err == nil && n >= 0
		}
	}
	return 0, false
}

// nativeSyscallEntry is the reason the root's entry stop is not one the
// install can inject into; "" when it is an x86_64 entry through a syscall
// instruction.
func nativeSyscallEntry(pid int, entry unix.PtraceRegs) string {
	info, err := ptraceSyscallInfo(pid)
	switch {
	case err != nil:
		return fmt.Sprintf("the kernel does not say which syscall entry the traced command is at (%v)", err)
	case info.op != unix.PTRACE_SYSCALL_INFO_ENTRY:
		return fmt.Sprintf("the traced command's first syscall stop is not an entry (op %d)", info.op)
	case info.arch != unix.AUDIT_ARCH_X86_64 || entry.Orig_rax&x32SyscallBit != 0:
		return "the traced command's first syscall is not a native x86_64 one"
	}
	var insn [2]byte
	if n, err := unix.PtracePeekText(pid, uintptr(entry.Rip-2), insn[:]); err != nil || n != 2 || insn != [2]byte{0x0f, 0x05} {
		return "the traced command's first syscall was not entered through a syscall instruction"
	}
	return ""
}

// rewindSyscall moves the instruction pointer back over the 2-byte syscall
// instruction with nr in rax, so the resumed tracee enters syscall nr. At the
// exit stop it is applied to, orig_rax -1 says no syscall is in progress, so
// no restart logic reads the registers being set.
func rewindSyscall(regs *unix.PtraceRegs, nr uint64) {
	regs.Rip -= 2
	regs.Rax = nr
	regs.Orig_rax = ^uint64(0)
}

// waitSyscallStop waits for the root's next syscall stop. Any other stop is
// resumed as the trace loop resumes it (resumeSignal): a signal of the
// program's own is delivered, which before its first syscall either kills it
// or is ignored, since it has installed no handler. gone: the root exited or
// was killed.
func (in *seccompInstaller) waitSyscallStop() (gone bool, err error) {
	p := in.p
	for {
		var status unix.WaitStatus
		if _, err := unix.Wait4(p.parentPid, &status, unix.WALL, nil); err != nil {
			return false, err
		}
		switch {
		case status.Exited():
			p.exitCode = status.ExitStatus()
			p.recordExitStatus(p.parentPid, status)
			return true, nil
		case status.Signaled():
			p.exitCode = 128 + int(status.Signal())
			p.recordExitStatus(p.parentPid, status)
			return true, nil
		case status.Stopped() && status.StopSignal() == unix.SIGTRAP|unix.PTRACE_EVENT_STOP:
			op, err := ptraceSyscallInfoOp(p.parentPid)
			if err != nil {
				return false, err
			}
			in.atEntry = op == unix.PTRACE_SYSCALL_INFO_ENTRY
			return false, nil
		case status.Stopped():
			if err := unix.PtraceSyscall(p.parentPid, p.resumeSignal(p.parentPid, status)); err != nil {
				return false, err
			}
		}
	}
}

// call runs syscall nr in the root and returns its result. fromEntry: the root
// is at its first syscall's entry stop, whose number and arguments are
// replaced; otherwise it is at an injected syscall's exit stop and is rewound
// onto the syscall instruction to enter again.
func (in *seccompInstaller) call(entry unix.PtraceRegs, fromEntry bool, nr uint64, args [6]uint64) (ret int64, gone bool, err error) {
	pid := in.p.parentPid
	if in.nrFor != nil {
		nr = in.nrFor(nr)
	}
	regs := entry
	if fromEntry {
		regs.Orig_rax = nr
	} else {
		rewindSyscall(&regs, nr)
	}
	regs.Rdi, regs.Rsi, regs.Rdx = args[0], args[1], args[2]
	regs.R10, regs.R8, regs.R9 = args[3], args[4], args[5]
	if err := unix.PtraceSetRegs(pid, &regs); err != nil {
		return 0, false, err
	}
	if !fromEntry {
		if err := unix.PtraceSyscall(pid, 0); err != nil {
			return 0, false, err
		}
		if gone, err := in.waitSyscallStop(); gone || err != nil {
			return 0, gone, err
		}
		if !in.atEntry {
			return 0, false, fmt.Errorf("ptrace: seccomp install: no entry stop for injected syscall %d", nr)
		}
	}
	if err := unix.PtraceSyscall(pid, 0); err != nil {
		return 0, false, err
	}
	if gone, err := in.waitSyscallStop(); gone || err != nil {
		return 0, gone, err
	}
	if in.atEntry {
		return 0, false, fmt.Errorf("ptrace: seccomp install: no exit stop for injected syscall %d", nr)
	}
	if err := unix.PtraceGetRegs(pid, &regs); err != nil {
		return 0, false, err
	}
	return getSyscallReturn(regs), false, nil
}
