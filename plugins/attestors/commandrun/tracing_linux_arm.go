// Copyright 2021 The Witness Contributors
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

//go:build linux && arm

package commandrun

import (
	"golang.org/x/sys/unix"
)

func getSyscallId(regs unix.PtraceRegs) uint32 {
	// arm32 has some nuance here with OABI vs EABI... punting for now and just using R7
	return regs.Uregs[7]
}

func getSyscallArgs(regs unix.PtraceRegs) []uintptr {
	return []uintptr{
		uintptr(regs.Uregs[0]),
		uintptr(regs.Uregs[1]),
		uintptr(regs.Uregs[2]),
		uintptr(regs.Uregs[3]),
		uintptr(regs.Uregs[4]),
		uintptr(regs.Uregs[5]),
	}
}

func getNativeUint(n int) uint32 {
	return uint32(n)
}

// getSyscallReturn is the syscall's return value at a syscall-exit stop.
func getSyscallReturn(regs unix.PtraceRegs) int64 {
	return int64(int32(regs.Uregs[0])) //nolint:gosec // the kernel's signed return in an unsigned register
}

// ptraceSetSyscall is arm's PTRACE_SET_SYSCALL.
const ptraceSetSyscall = 23

// skipSyscall makes the stopped tracee's current syscall entry run nothing:
// arm changes the number with PTRACE_SET_SYSCALL, not the registers.
func skipSyscall(pid int, _ unix.PtraceRegs) error {
	_, _, e := unix.Syscall6(unix.SYS_PTRACE, ptraceSetSyscall, uintptr(pid), 0, ^uintptr(0), 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

// setSyscallReturn sets the value the tracee's syscall returns, at its exit stop.
func setSyscallReturn(pid int, regs unix.PtraceRegs, v int64) error {
	regs.Uregs[0] = uint32(int32(v)) //nolint:gosec // an errno fits
	return unix.PtraceSetRegs(pid, &regs)
}

// The legacy path syscalls rename, link, unlink, rmdir, chmod, open and creat exist on this
// architecture; handleSyscall records them like their *at forms.
const (
	sysRename = unix.SYS_RENAME
	sysUnlink = unix.SYS_UNLINK
	sysRmdir  = unix.SYS_RMDIR
	sysMkdir  = unix.SYS_MKDIR
	sysChmod  = unix.SYS_CHMOD
	sysDup2   = unix.SYS_DUP2
	sysOpen   = unix.SYS_OPEN
	sysCreat  = unix.SYS_CREAT
	sysLink   = unix.SYS_LINK
	sysMmap   = unix.SYS_MMAP2
	// sysSocketcall: arm EABI has recvmsg directly; a number no syscall has.
	sysSocketcall = 1<<32 - 1
)
