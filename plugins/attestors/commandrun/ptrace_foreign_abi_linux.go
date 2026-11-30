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

import "golang.org/x/sys/unix"

// Syscalls made through another ABI.
//
// An x86_64 task can make ia32 syscalls (int 0x80, or a 32-bit program) and,
// where the kernel has it, x32 ones. Their numbers come from another table:
// ia32 175 is rt_sigprocmask where x86_64 175 is init_module, ia32 4 is write
// where x86_64 4 is stat, and an x32 number carries a bit no native number
// has. Their arguments are in other registers. handleSyscall reads the native
// table and the native registers, so run on such a call it recorded a kernel
// module load for a signal mask change, and nothing for an open.
//
// The kernel says which table it dispatched and the number in it
// (PTRACE_GET_SYSCALL_INFO, Linux 5.3). A call it reports as foreign reaches
// no native handler, at entry or at exit. What the tracer refuses stays
// refused, from the kernel's number: io_uring and openat2 have the same
// numbers in ia32, x32 and x86_64 (every syscall added since 5.1 does). And
// each such call is counted in syscallStopsLost: the tracer does not decode
// it, so it is an event the trace did not record, and the trace says so.

// The syscall numbers every x86 ABI shares, for the calls the tracer refuses.
const (
	unifiedIOUringSetup    = 425
	unifiedIOUringEnter    = 426
	unifiedIOUringRegister = 427
	unifiedOpenat2         = 437
)

// foreignSyscallInfo reports whether the kernel's record of a syscall-entry
// stop names another ABI than the tracer's native one. On an architecture
// with no native audit arch to compare (nativeAuditArch 0) nothing is.
func foreignSyscallInfo(info syscallStopInfo) bool {
	if nativeAuditArch == 0 {
		return false
	}
	if info.arch != nativeAuditArch {
		return true
	}
	// x32 shares x86_64's audit arch: its calls carry a bit in the number,
	// and its table's own entries are 512 to 547.
	return nativeAuditArch == unix.AUDIT_ARCH_X86_64 &&
		(info.nr&x32SyscallBit != 0 || info.nr >= x32OnlyFirst && info.nr <= x32OnlyLast)
}

// foreignSyscallEntry reports whether the entry stop being handled is of a
// syscall the kernel reports as foreign. Without a report (before Linux 5.3)
// it is not known to be, and the caller falls back on the registers.
func (p *ptraceContext) foreignSyscallEntry() bool {
	return p.stopInfoOK && foreignSyscallInfo(p.stopInfo)
}

// handleForeignEntry handles the entry stop of a syscall made through another
// ABI: refused when it is one the tracer refuses, counted, and otherwise left
// alone. Its exit stop is handleForeignExit's.
func (p *ptraceContext) handleForeignEntry(pid int, regs unix.PtraceRegs) {
	if p.foreignInSyscall == nil {
		p.foreignInSyscall = make(map[int]bool)
	}
	p.foreignInSyscall[pid] = true
	p.syscallStopsLost++
	p.lookups.loseCompat(pid)
	// Under the tracer's seccomp filter, an attempt to set a seccomp policy
	// and a CLONE_UNTRACED clone are refused through any ABI
	// (tracing_seccomp_linux.go).
	p.refuseForeignUnderFilter(pid, regs)
	switch p.stopInfo.nr &^ x32SyscallBit {
	case unifiedIOUringSetup, unifiedIOUringEnter, unifiedIOUringRegister:
		if !p.denyIOUring {
			p.ioUringUntraced++
			break
		}
		p.ioUringEntry(pid, regs, unix.ENOSYS)
	case unifiedOpenat2:
		p.openat2Entry(pid, regs)
	}
	_, uring := p.ioUringSkipped[pid]
	p.syscallExitRecords[pid] = uring || p.openat2Skipped[pid]
}

// handleForeignExit handles the exit stop of a syscall made through another
// ABI: it gives a refused call its ENOSYS, and reads nothing else.
func (p *ptraceContext) handleForeignExit(pid int, regs unix.PtraceRegs) {
	if _, ok := p.ioUringSkipped[pid]; ok {
		p.ioUringExit(pid, regs)
		return
	}
	p.openat2Exit(pid, regs)
}
