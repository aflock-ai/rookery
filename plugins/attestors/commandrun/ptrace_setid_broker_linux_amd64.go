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

import "golang.org/x/sys/unix"

// userCS64 is the code segment of a 64-bit user task. A 32-bit (ia32) task
// numbers its syscalls differently, so its stops are never brokered.
const userCS64 = 0x33

// nativeAuditArch is the AUDIT_ARCH_ value PTRACE_GET_SYSCALL_INFO reports for
// a syscall the kernel dispatched through the x86-64 table, never ia32 (int $0x80, sysenter).
const nativeAuditArch = unix.AUDIT_ARCH_X86_64

// nativeSyscallABI reports whether the stopped task makes 64-bit syscalls.
func nativeSyscallABI(regs unix.PtraceRegs) bool {
	return regs.Cs == userCS64
}

// setSyscallExitGroup turns the stopped task's syscall, at its entry stop,
// into exit_group(status).
func setSyscallExitGroup(pid int, regs unix.PtraceRegs, status int) error {
	regs.Orig_rax = unix.SYS_EXIT_GROUP
	regs.Rdi = uint64(status) //nolint:gosec // G115: an exit status, 0-255
	return unix.PtraceSetRegs(pid, &regs)
}
