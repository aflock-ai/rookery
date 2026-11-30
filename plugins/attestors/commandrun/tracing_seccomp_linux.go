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
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/aflock-ai/rookery/attestation/log"
	"golang.org/x/sys/unix"
)

// EnvVarPtraceSeccomp turns the ptrace tracer's seccomp filter on (#13388,
// docs/design/planned/ptrace-seccomp-filter.md).
//
//	off (default)  every tracee resumes with PTRACE_SYSCALL and stops twice
//	               on every syscall, as it always has. Nothing is installed.
//	on             the root tracee gets a seccomp filter that traps only the
//	               syscalls handleSyscall records; tracees resume with
//	               PTRACE_CONT, and with PTRACE_SYSCALL only to reach the exit
//	               stop of a syscall that records there (exitRecords). When
//	               the filter cannot be installed the trace runs as under
//	               off, and diagnostics.ptraceSeccomp says why.
//
// The filter cannot be removed, changes what a traced program can do with
// seccomp itself, and can be outranked by a filter the program installs; the
// design doc lists each, and the default stays off until they are named gaps.
const EnvVarPtraceSeccomp = "CILOCK_PTRACE_SECCOMP"

// seccompDefaultOn is the mode when EnvVarPtraceSeccomp is unset.
const seccompDefaultOn = false

// seccompStatusFilter begins diagnostics.ptraceSeccomp when the filter is on;
// what the install changed in the command besides follows it.
const seccompStatusFilter = "filter"

// ptraceSeccompWanted reads EnvVarPtraceSeccomp. A value that is neither on
// nor off keeps the per-syscall path, which needs nothing from the kernel.
func ptraceSeccompWanted() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvVarPtraceSeccomp)))
	switch v {
	case "":
		return seccompDefaultOn
	case "on":
		return true
	case "off":
		return false
	}
	log.Warnf("cilock-trace: %s=%q is neither on nor off; tracing without the seccomp filter", EnvVarPtraceSeccomp, v)
	return false
}

// seccompRootState is where an install attempt left the stopped root.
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
	// reason says why not, when it is not. Installed, it is empty or says
	// what the install changed in the command besides the filter.
	reason string
	state  seccompRootState
	// entry is the root's registers at its first syscall's entry stop, in
	// every state but seccompRootUntouched.
	entry unix.PtraceRegs
}

// startRoot resumes the root from its post-exec stop: under the seccomp
// filter when EnvVarPtraceSeccomp asks for it and it installs, and with
// PTRACE_SYSCALL otherwise. rootDone: the root ended during the install.
func (p *ptraceContext) startRoot() (rootDone bool, err error) {
	pid := p.parentPid
	if !ptraceSeccompWanted() {
		return false, unix.PtraceSyscall(pid, 0)
	}
	if why := seccompBrokerConflict(); why != "" {
		p.seccompStatus = "off: " + why
		log.Warnf("cilock-trace: %s=on, but the seccomp filter is not installed (%s); every syscall stops the traced command", EnvVarPtraceSeccomp, why)
		return false, unix.PtraceSyscall(pid, 0)
	}
	got, err := p.installSeccomp()
	if err != nil {
		return false, err
	}
	switch {
	case got.state == seccompRootGone:
		p.seccompStatus = "off: " + got.reason
		return true, nil
	case got.installed:
		p.seccompActive = true
		p.seccompStatus = seccompStatusFilter
		if got.reason != "" {
			p.seccompStatus += "; " + got.reason
		}
		p.awaitingExit = make(map[int]bool)
		return false, unix.PtraceCont(pid, 0)
	}
	p.seccompStatus = "off: " + got.reason
	log.Warnf("cilock-trace: %s=on, but the seccomp filter is not installed (%s); every syscall stops the traced command", EnvVarPtraceSeccomp, got.reason)
	if got.state == seccompRootAtEntry {
		// The loop never sees this entry stop: handle it as it would have.
		p.handleSyscallStop(pid)
	}
	return false, unix.PtraceSyscall(pid, 0)
}

// resume continues a stopped tracee. Without the filter every tracee resumes
// with PTRACE_SYSCALL. Under it a tracee resumes with PTRACE_CONT, so only a
// trapped syscall stops it, except while it is owed a syscall's exit stop
// (awaitExit), or after its exec became a brokered helper's exit_group, when
// any syscall it still reaches must stop (killContinuedBrokered).
func (p *ptraceContext) resume(pid, sig int) error {
	if p.seccompActive && !p.awaitingExit[pid] && !p.brokeredExit[pid] {
		return unix.PtraceCont(pid, sig)
	}
	return unix.PtraceSyscall(pid, sig)
}

// awaitExit records, under the filter, whether tid's next resume is for a
// syscall's exit stop.
func (p *ptraceContext) awaitExit(tid int, want bool) {
	switch {
	case !p.seccompActive:
	case want:
		p.awaitingExit[tid] = true
	default:
		delete(p.awaitingExit, tid)
	}
}

// onSeccompStop handles a PTRACE_EVENT_SECCOMP stop: a syscall the filter
// trapped, at its entry, its arguments in the registers as at a syscall-entry
// stop. It is handled as that entry stop is (syscallEntry), from the kernel's
// own report of the call, so a syscall made through another ABI is treated
// here exactly as on the per-syscall path. It reports whether the syscall's
// exit stop is wanted.
func (p *ptraceContext) onSeccompStop(pid int) (wantExit bool) {
	if p.brokeredExit[pid] {
		p.killContinuedBrokered(pid)
		return false
	}
	if p.awaitingExit[pid] {
		// Resumed with PTRACE_SYSCALL, the tid stopped at this syscall's
		// entry first, and that stop handled it.
		return true
	}
	msg, err := unix.PtraceGetEventMsg(pid)
	regs := unix.PtraceRegs{}
	if err == nil {
		err = unix.PtraceGetRegs(pid, &regs)
	}
	var info syscallStopInfo
	if err == nil {
		info, err = p.readSyscallInfo(pid)
	}
	if err != nil {
		p.unreadSeccompStop(pid, err)
		return false
	}
	if data := msg & unix.SECCOMP_RET_DATA; data != seccompTrapNative && data != seccompTrapForeign {
		// Not the tracer's data. No other filter should exist: one the
		// command inherited keeps the filter from being installed, and one
		// a traced process tries to add is refused. If one does, its
		// SECCOMP_RET_TRACE is not the tracer's to answer: with no tracer
		// listening for seccomp events, as on the per-syscall path, the
		// kernel fails that syscall with ENOSYS; skipped here, it returns
		// the same.
		p.refuseAtEntry(pid, regs)
		return false
	}
	delete(p.pendingExec, pid)
	p.stopInfo, p.stopInfoOK = info, true
	p.syscallEntry(pid, regs)
	wantExit = p.syscallExitRecords[pid]
	if !wantExit {
		// Resumed with PTRACE_CONT, the syscall has no exit stop: nothing
		// is owed one.
		delete(p.syscallExitRecords, pid)
	}
	return wantExit
}

// unreadSeccompStop handles a seccomp stop the tracer could not read. The
// syscall behind it is one the filter trapped, and it may be one the tracer
// refuses (io_uring, openat2, a seccomp policy, clone3): resumed unread, it
// would run.
//
// ESRCH means the task is gone or dying, as at an unread syscall stop: it
// runs nothing more, and the stop is settled by its next report (lostStop).
// Any other error leaves a live task at a syscall the tracer cannot judge.
// It is killed where it stands, since a task killed at a syscall's entry
// never runs that syscall, and the stop is counted lost.
func (p *ptraceContext) unreadSeccompStop(pid int, err error) {
	log.Debugf("(tracing) seccomp stop for pid %d not recorded: %v", pid, err)
	if errors.Is(err, unix.ESRCH) {
		p.lostStop(pid, false, false)
		return
	}
	log.Warnf("cilock-trace: could not read pid %d at a syscall the seccomp filter trapped (%v); killing it so the syscall does not run unjudged", pid, err)
	_ = seccompStopKill(pid)
	p.syscallStopsLost++
}

// seccompStopKill kills the task stopped at a seccomp stop the tracer could
// not read. A variable so a test can see the kill without making one.
var seccompStopKill = func(pid int) error { return unix.Kill(pid, unix.SIGKILL) }

// seccompBrokerConflict is the reason the filter must not be installed
// because the set-id helper broker (#17286) could be needed; "" when it could
// not. The broker runs newuidmap or newgidmap for a task an unprivileged
// tracer holds, and only for a task with no_new_privs clear and the tracer's
// own seccomp state. The install changes both in every traced process, so
// under the filter the broker would refuse every helper and a rootless
// build's id map write would fail. Where the broker can engage (the tracer
// lacks CAP_SYS_PTRACE and a helper is installed) the per-syscall path is
// kept.
func seccompBrokerConflict() string {
	if tracerHoldsSysPtrace() {
		return ""
	}
	for _, dir := range setIDHelperDirs {
		for _, name := range slices.Sorted(maps.Keys(setIDHelperNames)) {
			if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
				return "the set-id helper broker may be needed (" + filepath.Join(dir, name) + " is installed and cilock lacks CAP_SYS_PTRACE), and it does not run a helper for a process under the tracer's filter"
			}
		}
	}
	return ""
}

// refuseTraceeSeccomp refuses, under the tracer's filter, a traced process's
// attempt to set a seccomp policy of its own, at the attempt's entry. On the
// per-syscall path it does nothing: every syscall stops before any filter
// runs, so no policy can hide one from the tracer, and the attempt runs as it
// always has.
//
// Under the filter the attempt is skipped and returns ENOSYS, as on a kernel
// built without seccomp, and is counted and recorded as a syscall event. A
// policy the process installed would be consulted with the tracer's on every
// syscall, and the kernel takes the action of highest precedence: ERRNO, TRAP
// and KILL outrank SECCOMP_RET_TRACE and hide the attempt, a USER_NOTIF
// supervisor can let the syscall run with no stop at the tracer (past the
// io_uring and openat2 refusals too), and a SECCOMP_RET_TRACE of a newer
// filter replaces the data the tracer tells its own traps by. None of that
// can be undone once the filter is in, and threads already running under
// PTRACE_CONT cannot be recalled, so the install does not happen. This is the
// precedent of io_uring and openat2 under this tracer (#15652, #14151): what
// cannot be observed is refused, and a build that needs it runs with the
// filter off.
func (p *ptraceContext) refuseTraceeSeccomp(pid int, regs unix.PtraceRegs, call string) {
	if !p.seccompActive {
		return
	}
	p.traceeSeccompRefused++
	p.refuseAtEntry(pid, regs)
	procInfo := p.getProcInfo(pid)
	procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
		Syscall: "seccomp",
		Detail: call + ": an attempt to set its own seccomp policy; refused with ENOSYS, because the tracer relies on its own seccomp filter (" +
			EnvVarPtraceSeccomp + "=on) and that policy could hide syscalls from it",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// refuseUntracedClone runs at the entry of a clone or clone3 under the
// tracer's filter and keeps a CLONE_UNTRACED child from being made. Such a
// child has no tracer and inherits the filter, so every syscall the filter
// traps would fail for it with ENOSYS, its execve first: it would be made and
// could do nothing.
//
//   - clone: its flags are its first argument, a register nothing else can
//     change while the caller is stopped here. With CLONE_UNTRACED the call
//     is refused with ENOSYS.
//   - clone3: its flags are in a struct in memory, which the kernel reads
//     after this stop and which another thread, or another process through a
//     shared mapping, can change in between. No read the tracer makes can
//     prove what the kernel will see, so every clone3 is refused with ENOSYS,
//     the answer of a kernel before 5.3, which has no clone3. glibc, musl,
//     the Go runtime and Rust's std all make their threads and children with
//     clone when clone3 is not there, and clone's flags can be checked.
//
// It reports whether the call was refused. Off the filter it does nothing:
// clone3 runs, and a CLONE_UNTRACED child runs untraced, as it always has,
// and is counted (noteCloneExit, descendants-unobserved).
func (p *ptraceContext) refuseUntracedClone(pid int, nr uint64, regs unix.PtraceRegs, args []uintptr) (refused bool) {
	if !p.seccompActive {
		return false
	}
	switch {
	case nr == unix.SYS_CLONE3:
		p.clone3Refused++
	case nr == unix.SYS_CLONE && uint64(args[0])&unix.CLONE_UNTRACED != 0:
		p.noteRefusedClone(pid)
	default:
		return false
	}
	p.refuseAtEntry(pid, regs)
	return true
}

// noteRefusedClone records a refused CLONE_UNTRACED clone as a syscall event.
// (A refused clone3 is not an event: every thread a C library starts tries
// one first. It is counted in diagnostics.ptraceSeccomp.)
func (p *ptraceContext) noteRefusedClone(pid int) {
	procInfo := p.getProcInfo(pid)
	procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
		Syscall: "clone",
		Detail: "clone with CLONE_UNTRACED: refused with ENOSYS; under the tracer's seccomp filter an untraced child could make " +
			"none of the syscalls the filter traps",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// refuseAtEntry skips the syscall pid is stopped at the entry of. The kernel
// set its return register to -ENOSYS on the way in, and a skipped syscall
// returns what that register holds. A skip the kernel would not take must not
// let the call run: the task is killed at this stop, where a killed task
// never runs the syscall, and the stop is counted lost.
func (p *ptraceContext) refuseAtEntry(pid int, regs unix.PtraceRegs) {
	if err := skipSyscall(pid, regs); err != nil {
		log.Warnf("cilock-trace: could not refuse a syscall in pid %d (%v); killing the task so it does not run", pid, err)
		_ = unix.Kill(pid, unix.SIGKILL)
		p.syscallStopsLost++
	}
}

// refuseForeignUnderFilter applies, to a syscall made through another ABI,
// the two refusals the tracer's filter needs: an attempt to set a seccomp
// policy (refuseTraceeSeccomp) and what refuseUntracedClone refuses. The registers do
// not say what the call is, so the kernel's decoding of the stop is read
// (PTRACE_GET_SYSCALL_INFO). A decoding that cannot be read, or that names an
// ABI whose table the tracer does not know, is refused.
func (p *ptraceContext) refuseForeignUnderFilter(pid int, regs unix.PtraceRegs) {
	if !p.seccompActive {
		return
	}
	info, err := ptraceSyscallArgsInfo(pid)
	switch {
	case err != nil || foreignSeccompInstall(info):
		p.refuseTraceeSeccomp(pid, regs, "a call through another syscall ABI")
	default:
		p.refuseForeignClone(pid, regs, info)
	}
}

// refuseForeignClone is refuseUntracedClone for a syscall made through ia32
// or x32: every clone3, and a clone whose first argument has CLONE_UNTRACED.
func (p *ptraceContext) refuseForeignClone(pid int, regs unix.PtraceRegs, info syscallArgsInfo) {
	const ia32Clone = 120 // arch/x86/entry/syscalls/syscall_32.tbl; clone3 is 435 in every table
	var cloneNr, clone3Nr uint64
	switch {
	case info.arch == unix.AUDIT_ARCH_I386:
		cloneNr, clone3Nr = ia32Clone, unix.SYS_CLONE3
	case info.arch == unix.AUDIT_ARCH_X86_64 && info.nr&x32SyscallBit != 0:
		cloneNr, clone3Nr = x32SyscallBit|unix.SYS_CLONE, x32SyscallBit|unix.SYS_CLONE3
	default:
		return
	}
	switch {
	case info.nr == clone3Nr:
		p.clone3Refused++
	case info.nr == cloneNr && info.args[0]&unix.CLONE_UNTRACED != 0:
		p.noteRefusedClone(pid)
	default:
		return
	}
	p.refuseAtEntry(pid, regs)
}

// foreignSeccompInstall reports whether a syscall made through another ABI
// sets a seccomp policy.
func foreignSeccompInstall(info syscallArgsInfo) bool {
	var seccompNr, prctlNr uint64
	switch {
	case info.arch == unix.AUDIT_ARCH_I386:
		seccompNr, prctlNr = 354, 172 // arch/x86/entry/syscalls/syscall_32.tbl
	case info.arch == unix.AUDIT_ARCH_X86_64 && info.nr&x32SyscallBit != 0:
		// x32 shares seccomp's and prctl's numbers with x86_64, bit set.
		seccompNr, prctlNr = x32SyscallBit|unix.SYS_SECCOMP, x32SyscallBit|unix.SYS_PRCTL
	case info.arch == unix.AUDIT_ARCH_X86_64 && info.nr >= x32OnlyFirst && info.nr <= x32OnlyLast:
		return false // the x32 table's own entries: neither is among them
	default:
		return true
	}
	switch info.nr {
	case seccompNr:
		op := uint32(info.args[0]) //nolint:gosec // G115: op is an unsigned int
		return op != unix.SECCOMP_GET_ACTION_AVAIL && op != unix.SECCOMP_GET_NOTIF_SIZES
	case prctlNr:
		return uint32(info.args[0]) == unix.PR_SET_SECCOMP //nolint:gosec // G115: option is an int
	}
	return false
}

// syscallArgsInfo is the kernel's decoding of the syscall a tracee is
// stopped at the entry of, in the ABI it was made in.
type syscallArgsInfo struct {
	arch uint32
	nr   uint64
	args [6]uint64
}

// ptraceSyscallArgsInfo reads struct ptrace_syscall_info at a syscall-entry
// or a seccomp stop: u8 op, pad, u32 arch, u64 instruction_pointer, u64
// stack_pointer, then { u64 nr; u64 args[6]; ... } for both kinds.
func ptraceSyscallArgsInfo(pid int) (syscallArgsInfo, error) {
	var b [128]byte
	n, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GET_SYSCALL_INFO, uintptr(pid),
		uintptr(len(b)), uintptr(unsafe.Pointer(&b[0])), 0, 0) //nolint:gosec // G103: the kernel writes at most len(b) bytes
	if errno != 0 {
		return syscallArgsInfo{}, errno
	}
	return decodeSyscallArgsInfo(b[:min(int(n), len(b))]) //nolint:gosec // G115: the kernel's byte count
}

func decodeSyscallArgsInfo(b []byte) (syscallArgsInfo, error) {
	const nrOff, argsOff, end = 24, 32, 32 + 6*8
	if len(b) < end || (b[0] != unix.PTRACE_SYSCALL_INFO_ENTRY && b[0] != unix.PTRACE_SYSCALL_INFO_SECCOMP) {
		return syscallArgsInfo{}, fmt.Errorf("PTRACE_GET_SYSCALL_INFO returned %d bytes with op %d, not a syscall entry", len(b), append(b, 0)[0])
	}
	info := syscallArgsInfo{arch: binary.NativeEndian.Uint32(b[4:8]), nr: binary.NativeEndian.Uint64(b[nrOff:])}
	for i := range info.args {
		info.args[i] = binary.NativeEndian.Uint64(b[argsOff+8*i:])
	}
	return info, nil
}

// seccompReport is diagnostics.ptraceSeccomp: the status, and what the tracer
// refused under the filter.
func (p *ptraceContext) seccompReport() string {
	out := p.seccompStatus
	if p.traceeSeccompRefused > 0 {
		out += fmt.Sprintf("; refused %d attempt(s) of traced processes to set a seccomp policy of their own (ENOSYS)", p.traceeSeccompRefused)
	}
	if p.clone3Refused > 0 {
		out += fmt.Sprintf("; refused %d clone3 call(s) (ENOSYS)", p.clone3Refused)
	}
	return out
}
