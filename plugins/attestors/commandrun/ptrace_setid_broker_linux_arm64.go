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

//go:build linux && arm64

package commandrun

import "golang.org/x/sys/unix"

// psrMode32 is PSR_MODE32_BIT: set for an AArch32 (compat) task, whose
// syscalls are numbered differently, so its stops are never brokered.
const psrMode32 = 0x10

// nativeAuditArch is the AUDIT_ARCH_ value PTRACE_GET_SYSCALL_INFO reports for
// a syscall the kernel dispatched through the AArch64 table, never AArch32.
const nativeAuditArch = unix.AUDIT_ARCH_AARCH64

// nativeSyscallABI reports whether the stopped task makes AArch64 syscalls.
func nativeSyscallABI(regs unix.PtraceRegs) bool {
	return regs.Pstate&psrMode32 == 0
}

// setSyscallExitGroup turns the stopped task's syscall, at its entry stop,
// into exit_group(status). x0 is set first: if the number then cannot be
// changed, the task's execve sees a bad pathname and fails, still traced.
func setSyscallExitGroup(pid int, regs unix.PtraceRegs, status int) error {
	regs.Regs[0] = uint64(status) //nolint:gosec // G115: an exit status, 0-255
	if err := unix.PtraceSetRegs(pid, &regs); err != nil {
		return err
	}
	return setSyscallNr(pid, unix.SYS_EXIT_GROUP)
}
