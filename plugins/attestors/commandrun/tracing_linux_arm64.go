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

//go:build linux && arm64

package commandrun

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

func getSyscallId(regs unix.PtraceRegs) uint64 {
	return regs.Regs[8]
}

func getSyscallArgs(regs unix.PtraceRegs) []uintptr {
	return []uintptr{
		uintptr(regs.Regs[0]),
		uintptr(regs.Regs[1]),
		uintptr(regs.Regs[2]),
		uintptr(regs.Regs[3]),
		uintptr(regs.Regs[4]),
		uintptr(regs.Regs[5]),
	}
}

func getNativeUint(n int) uint64 {
	return uint64(n) //nolint:gosec // syscall register value, non-negative by contract
}

// getSyscallReturn is the syscall's return value at a syscall-exit stop.
func getSyscallReturn(regs unix.PtraceRegs) int64 {
	return int64(regs.Regs[0]) //nolint:gosec // the kernel's signed return in an unsigned register
}

// ntARMSystemCall is NT_ARM_SYSTEM_CALL, the regset holding the syscall
// number: arm64 takes a changed number from it, not from x8.
const ntARMSystemCall = 0x404

// skipSyscall makes the stopped tracee's current syscall entry run nothing:
// number -1 is no syscall, and the exit stop sets x0 (setSyscallReturn).
func skipSyscall(pid int, _ unix.PtraceRegs) error {
	return setSyscallNr(pid, -1)
}

// setSyscallNr replaces the stopped tracee's syscall number at its entry stop.
func setSyscallNr(pid int, sysno int32) error {
	nr := sysno
	iov := unix.Iovec{Base: (*byte)(unsafe.Pointer(&nr))} //nolint:gosec // G103: the kernel reads 4 bytes
	iov.SetLen(4)
	_, _, e := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SETREGSET, uintptr(pid), ntARMSystemCall, uintptr(unsafe.Pointer(&iov)), 0, 0) //nolint:gosec // G103
	if e != 0 {
		return e
	}
	return nil
}

// setSyscallReturn sets the value the tracee's syscall returns, at its exit stop.
func setSyscallReturn(pid int, regs unix.PtraceRegs, v int64) error {
	regs.Regs[0] = uint64(v) //nolint:gosec // a negative errno in the unsigned register, as the kernel writes it
	return unix.PtraceSetRegs(pid, &regs)
}

// arm64 has no rename, link, unlink, rmdir, chmod, dup2, open or creat syscall (only the *at
// forms and dup3). These numbers are above any syscall number, so their cases
// in handleSyscall never match. (Syscall 33 here is mknodat: the literal 33
// once used for dup2 read a mknodat as a dup2 on arm64.)
// sysMmap is arm64's mmap, a real syscall here.
const sysMmap = unix.SYS_MMAP

const (
	sysRename = 1<<32 + iota
	sysUnlink
	sysRmdir
	sysMkdir
	sysChmod
	sysDup2
	sysOpen
	sysCreat
	sysLink
	sysSocketcall
)
