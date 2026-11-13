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

//go:build linux && amd64

package commandrun

import (
	"golang.org/x/sys/unix"
)

func getSyscallId(regs unix.PtraceRegs) uint64 {
	return regs.Orig_rax
}

func getSyscallArgs(regs unix.PtraceRegs) []uintptr {
	return []uintptr{
		uintptr(regs.Rdi),
		uintptr(regs.Rsi),
		uintptr(regs.Rdx),
		uintptr(regs.R10),
		uintptr(regs.R8),
		uintptr(regs.R9),
	}
}

func getNativeUint(n int) uint64 {
	return uint64(n) //nolint:gosec
}

// getSyscallReturn is the syscall's return value at a syscall-exit stop.
func getSyscallReturn(regs unix.PtraceRegs) int64 {
	return int64(regs.Rax) //nolint:gosec // the kernel's signed return in an unsigned register
}

// skipSyscall makes the stopped tracee's current syscall entry run nothing:
// orig_rax -1 is no syscall, and the kernel leaves rax for the exit stop.
func skipSyscall(pid int, regs unix.PtraceRegs) error {
	regs.Orig_rax = ^uint64(0)
	return unix.PtraceSetRegs(pid, &regs)
}

// setSyscallReturn sets the value the tracee's syscall returns, at its exit stop.
func setSyscallReturn(pid int, regs unix.PtraceRegs, v int64) error {
	regs.Rax = uint64(v) //nolint:gosec // a negative errno in the unsigned register, as the kernel writes it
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
	sysMmap   = unix.SYS_MMAP
	// sysSocketcall does not exist here: a number no syscall has.
	sysSocketcall = 1 << 32
)
