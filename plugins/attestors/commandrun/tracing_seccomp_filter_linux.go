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
	"fmt"

	"golang.org/x/sys/unix"
)

// The ptrace tracer's seccomp filter: the program (#13388).
//
// Resumed with PTRACE_SYSCALL, a tracee stops twice on every syscall of every
// thread and waits for cilock's one tracer thread. A Go or JVM build spends
// its syscalls in futex, read and epoll, none of which the tracer records, so
// the cost follows threads times syscalls, not what the trace holds.
//
// This file builds a seccomp-bpf program that returns SECCOMP_RET_TRACE for
// exactly the syscalls handleSyscall has a case for (ptraceTrapSyscalls) and
// allows the rest. The install is tracing_seccomp_inject_linux_amd64.go and
// the tracer's side tracing_seccomp_linux.go.

// argCheck narrows a trapped syscall to the calls whose arguments the handler
// acts on: the instructions that follow the match on the syscall number, each
// path ending in a return. nil traps every call. A check may trap more than
// the handler records, never less.
type argCheck func() []unix.SockFilter

// trappedSyscall is one syscall the filter sends to the tracer. name is the
// arch-neutral name ptraceRecordedSyscalls uses; the parity test
// (TestSeccompTrapListIsHandleSyscallsCases) holds the names equal to
// handleSyscall's cases, so a case added there without an entry here fails.
type trappedSyscall struct {
	name string
	// nr is the number on this architecture. An alias for a syscall the
	// architecture does not have (sysOpen on arm64) is above 32 bits, and
	// buildSeccompFilter skips it.
	nr    uint64
	check argCheck
}

// ptraceTrapSyscalls is every syscall handleSyscall has a case for.
func ptraceTrapSyscalls() []trappedSyscall {
	return []trappedSyscall{
		{name: "execve", nr: unix.SYS_EXECVE},
		{name: "execveat", nr: unix.SYS_EXECVEAT},
		{name: "openat", nr: unix.SYS_OPENAT},
		{name: "open", nr: sysOpen},
		{name: "creat", nr: sysCreat},
		{name: "openat2", nr: unix.SYS_OPENAT2},
		{name: "open_by_handle_at", nr: unix.SYS_OPEN_BY_HANDLE_AT},
		// A lookup or a listing is recorded as a probe from its exit stop
		// (keepProbe, ptrace_lookups_linux.go).
		{name: "stat", nr: sysStat},
		{name: "lstat", nr: sysLstat},
		{name: "access", nr: sysAccess},
		{name: "readlink", nr: sysReadlink},
		{name: "newfstatat", nr: sysNewfstatat},
		{name: "statx", nr: sysStatx},
		{name: "faccessat", nr: sysFaccessat},
		{name: "faccessat2", nr: sysFaccessat2},
		{name: "readlinkat", nr: sysReadlinkat},
		{name: "getdents", nr: sysGetdents},
		{name: "getdents64", nr: sysGetdents64},
		{name: "vfork", nr: sysVfork},
		{name: "fork", nr: sysFork},
		{name: "close", nr: unix.SYS_CLOSE},
		{name: "close_range", nr: unix.SYS_CLOSE_RANGE},
		{name: "socket", nr: unix.SYS_SOCKET},
		{name: "connect", nr: unix.SYS_CONNECT},
		{name: "bind", nr: unix.SYS_BIND},
		// A sendto with no destination is recorded too, against the
		// socket's peer (recordConnectedSend), so every call traps.
		{name: "sendto", nr: unix.SYS_SENDTO},
		{name: "sendmsg", nr: unix.SYS_SENDMSG},
		{name: "sendmmsg", nr: unix.SYS_SENDMMSG},
		{name: "write", nr: unix.SYS_WRITE},
		{name: "pwrite64", nr: unix.SYS_PWRITE64},
		{name: "writev", nr: unix.SYS_WRITEV},
		{name: "pwritev", nr: unix.SYS_PWRITEV},
		{name: "pwritev2", nr: unix.SYS_PWRITEV2},
		{name: "sendfile", nr: unix.SYS_SENDFILE},
		{name: "splice", nr: unix.SYS_SPLICE},
		{name: "copy_file_range", nr: unix.SYS_COPY_FILE_RANGE},
		{name: "rename", nr: sysRename},
		{name: "renameat", nr: unix.SYS_RENAMEAT},
		{name: "renameat2", nr: unix.SYS_RENAMEAT2},
		{name: "link", nr: sysLink},
		{name: "linkat", nr: unix.SYS_LINKAT},
		{name: "unlink", nr: sysUnlink},
		{name: "rmdir", nr: sysRmdir},
		{name: "unlinkat", nr: unix.SYS_UNLINKAT},
		{name: "mkdir", nr: sysMkdir},
		{name: "mkdirat", nr: unix.SYS_MKDIRAT},
		{name: "chmod", nr: sysChmod},
		{name: "fchmod", nr: unix.SYS_FCHMOD},
		{name: "fchmodat", nr: unix.SYS_FCHMODAT},
		{name: "fchmodat2", nr: unix.SYS_FCHMODAT2},
		{name: "io_uring_setup", nr: unix.SYS_IO_URING_SETUP},
		{name: "io_uring_enter", nr: unix.SYS_IO_URING_ENTER},
		{name: "io_uring_register", nr: unix.SYS_IO_URING_REGISTER},
		{name: "recvmsg", nr: unix.SYS_RECVMSG},
		{name: "recvmmsg", nr: unix.SYS_RECVMMSG},
		{name: "pidfd_getfd", nr: unix.SYS_PIDFD_GETFD},
		{name: "socketcall", nr: sysSocketcall},
		{name: "process_vm_readv", nr: unix.SYS_PROCESS_VM_READV},
		{name: "process_vm_writev", nr: unix.SYS_PROCESS_VM_WRITEV},
		// The handler acts on a mapping of a descriptor only: a ring's
		// queues (isIOUringFD) and a shared file mapping (keepFDMap, which
		// returns at once for fd < 0). The kernel reads fd as an int, so fd
		// -1 is a low word of all ones, and that is malloc's every arena.
		{name: "mmap", nr: sysMmap, check: argLowNot(4, 0xffffffff)},
		{name: "memfd_create", nr: unix.SYS_MEMFD_CREATE},
		{name: "ptrace", nr: unix.SYS_PTRACE},
		{name: "mount", nr: unix.SYS_MOUNT},
		// Every clone is followed to its exit stop to find a child the
		// kernel did not attach (noteCloneEntry, noteCloneExit), so none is
		// narrowed by its flags; clone3's are in memory a filter cannot read.
		{name: "clone", nr: unix.SYS_CLONE},
		{name: "clone3", nr: unix.SYS_CLONE3},
		{name: "dup3", nr: unix.SYS_DUP3},
		{name: "dup2", nr: sysDup2},
		{name: "dup", nr: unix.SYS_DUP},
		// Handled only when it duplicates a descriptor. The kernel reads cmd
		// as an unsigned int: the low word.
		{name: "fcntl", nr: unix.SYS_FCNTL, check: argLowIn(1, unix.F_DUPFD, unix.F_DUPFD_CLOEXEC)},
		{name: "io_submit", nr: unix.SYS_IO_SUBMIT},
		// Recorded only when it makes memory executable; a JIT and a
		// garbage collector call it constantly without PROT_EXEC.
		{name: "mprotect", nr: unix.SYS_MPROTECT, check: argLowAny(2, unix.PROT_EXEC)},
		// Handled for these four options only. The kernel reads option as
		// an int: the low word. PR_SET_SECCOMP and seccomp(2) are how a
		// traced process installs a filter of its own.
		{name: "prctl", nr: unix.SYS_PRCTL,
			check: argLowIn(0, unix.PR_SET_NAME, unix.PR_SET_DUMPABLE, unix.PR_SET_NO_NEW_PRIVS, unix.PR_SET_SECCOMP)},
		{name: "seccomp", nr: unix.SYS_SECCOMP},
		{name: "chroot", nr: unix.SYS_CHROOT},
		{name: "pivot_root", nr: unix.SYS_PIVOT_ROOT},
		{name: "unshare", nr: unix.SYS_UNSHARE},
		{name: "setsid", nr: unix.SYS_SETSID},
		{name: "setns", nr: unix.SYS_SETNS},
		{name: "init_module", nr: unix.SYS_INIT_MODULE},
		{name: "finit_module", nr: unix.SYS_FINIT_MODULE},
	}
}

// struct seccomp_data: nr at 0, arch at 4, instruction_pointer at 8, args at
// 16. The argument words below are those of a little-endian ABI.
const (
	seccompDataNr   = 0
	seccompDataArch = 4
	seccompDataArgs = 16

	bpfLoadAbs = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	bpfJeq     = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	bpfJge     = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
	bpfJset    = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
	bpfRet     = unix.BPF_RET | unix.BPF_K

	// x32 syscalls carry this bit in nr on x86_64.
	x32SyscallBit = 0x40000000
	// The syscalls only the x32 table has (arch/x86/entry/syscalls/syscall_64.tbl).
	x32OnlyFirst = 512
	x32OnlyLast  = 547

	// The SECCOMP_RET_DATA of the filter's traps, which the tracer reads as
	// the ptrace event message: a native syscall on the trap list, and any
	// syscall from another ABI. A SECCOMP_RET_TRACE with other data is some
	// other filter's (the usual 0 of a filter a program installs), and the
	// tracer does not take it for its own.
	seccompTrapNative  = 0x7c1c
	seccompTrapForeign = 0x7c1f
)

func bpfStmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }

func bpfJump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

var (
	retTrace        = bpfStmt(bpfRet, unix.SECCOMP_RET_TRACE|seccompTrapNative)
	retTraceForeign = bpfStmt(bpfRet, unix.SECCOMP_RET_TRACE|seccompTrapForeign)
	retAllow        = bpfStmt(bpfRet, unix.SECCOMP_RET_ALLOW)
)

// argLow is the offset of the low 32 bits of argument i (0-5).
func argLow(i int) uint32 { return uint32(seccompDataArgs + 8*i) } //nolint:gosec // G115: i is 0-5

// argLowAny traps when the low word of argument i has any bit of mask set.
func argLowAny(i int, mask uint32) argCheck {
	return func() []unix.SockFilter {
		return []unix.SockFilter{
			bpfStmt(bpfLoadAbs, argLow(i)),
			bpfJump(bpfJset, mask, 0, 1),
			retTrace,
			retAllow,
		}
	}
}

// argLowNot traps unless the low word of argument i is v.
func argLowNot(i int, v uint32) argCheck {
	return func() []unix.SockFilter {
		return []unix.SockFilter{
			bpfStmt(bpfLoadAbs, argLow(i)),
			bpfJump(bpfJeq, v, 1, 0),
			retTrace,
			retAllow,
		}
	}
}

// argLowIn traps when the low word of argument i is one of vals.
func argLowIn(i int, vals ...uint32) argCheck {
	return func() []unix.SockFilter {
		out := []unix.SockFilter{bpfStmt(bpfLoadAbs, argLow(i))}
		for _, v := range vals {
			out = append(out, bpfJump(bpfJeq, v, 0, 1), retTrace)
		}
		return append(out, retAllow)
	}
}

// buildSeccompFilter assembles the program for one audit arch. A syscall
// from any other ABI (an ia32 int 0x80 on x86_64, or x32 when x32Bit is set)
// traps whatever its number, marked seccompTrapForeign: its numbers mean other
// syscalls, so the tracer must see all of them and decode none as native.
func buildSeccompFilter(auditArch uint32, x32Bit bool, list []trappedSyscall) ([]unix.SockFilter, error) {
	prog := []unix.SockFilter{
		bpfStmt(bpfLoadAbs, seccompDataArch),
		bpfJump(bpfJeq, auditArch, 1, 0),
		retTraceForeign,
		bpfStmt(bpfLoadAbs, seccompDataNr),
	}
	if x32Bit {
		prog = append(prog, bpfJump(bpfJge, x32SyscallBit, 0, 1), retTraceForeign)
		// Before Linux 5.4 the x32 table's own entries, 512 to 547,
		// were reachable from a 64-bit syscall without the bit: 520 ran
		// x32's execve. No native syscall has ever had these numbers.
		prog = append(prog,
			bpfJump(bpfJge, x32OnlyFirst, 0, 2),
			bpfJump(bpfJge, x32OnlyLast+1, 1, 0),
			retTraceForeign)
	}
	for _, s := range list {
		if s.nr > 0xffffffff {
			continue
		}
		nr := uint32(s.nr)
		if s.check == nil {
			prog = append(prog, bpfJump(bpfJeq, nr, 0, 1), retTrace)
			continue
		}
		// The check loads an argument over the syscall number, and every
		// path through it returns, so nothing after it reads the number.
		block := s.check()
		if len(block) > 255 {
			return nil, fmt.Errorf("seccomp filter: the check for %s is %d instructions, too long to jump over", s.name, len(block))
		}
		prog = append(prog, bpfJump(bpfJeq, nr, 0, uint8(len(block)))) //nolint:gosec // G115: bounded above
		prog = append(prog, block...)
	}
	prog = append(prog, retAllow)
	if len(prog) > unix.BPF_MAXINSNS {
		return nil, fmt.Errorf("seccomp filter: %d instructions is over BPF_MAXINSNS (%d)", len(prog), unix.BPF_MAXINSNS)
	}
	return prog, nil
}

// seccompFilterImage lays out a struct sock_fprog followed by its program, as
// a 64-bit little-endian tracee will read them at addr: {len u16, pad[6],
// filter *u64}, then the 8-byte sock_filter array the pointer names.
func seccompFilterImage(prog []unix.SockFilter, addr uint64) []byte {
	const fprogSize, insnSize = 16, 8
	buf := make([]byte, fprogSize+len(prog)*insnSize)
	binary.LittleEndian.PutUint16(buf[0:], uint16(len(prog))) //nolint:gosec // G115: at most BPF_MAXINSNS
	binary.LittleEndian.PutUint64(buf[8:], addr+fprogSize)
	off := fprogSize
	for _, f := range prog {
		binary.LittleEndian.PutUint16(buf[off:], f.Code)
		buf[off+2] = f.Jt
		buf[off+3] = f.Jf
		binary.LittleEndian.PutUint32(buf[off+4:], f.K)
		off += insnSize
	}
	return buf
}
