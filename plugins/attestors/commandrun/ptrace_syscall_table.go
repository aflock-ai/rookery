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

package commandrun

import "strings"

// ptraceRecordedSyscalls is every syscall handleSyscall (tracing_linux.go) has
// a case for, by its arch-neutral name (unix.SYS_FOO and the arch alias sysFoo
// are both "foo"; mmap is mmap2 on 386 and arm). TestPtraceSyscallTableMatchesHandleSyscall
// parses the switch and holds this list equal to it in both directions, so a
// handler added without a line here, or a line without a handler, fails a test.
//
// Recorded means a handler looks at the call, not that every effect is a
// record: unlinkat and renames are named at entry and cannot be proven to be
// the name the kernel used (see GapPathNameUnproven).
var ptraceRecordedSyscalls = []string{
	"execve", "execveat", "openat", "open", "creat", "openat2",
	"open_by_handle_at", "close", "close_range", "socket", "connect", "bind",
	"sendto", "sendmsg", "sendmmsg", "write", "pwrite64", "writev",
	"pwritev", "pwritev2", "sendfile", "splice", "copy_file_range", "rename",
	"renameat", "renameat2", "link", "linkat", "unlink", "rmdir",
	"unlinkat", "mkdir", "mkdirat", "chmod", "fchmod", "fchmodat", "fchmodat2", "io_uring_setup",
	"io_uring_enter", "io_uring_register", "recvmsg", "recvmmsg", "pidfd_getfd", "socketcall",
	"mmap", "memfd_create", "ptrace", "mount", "clone", "clone3",
	"dup3", "dup2", "mprotect", "prctl", "setsid", "setns",
	"init_module", "finit_module", "process_vm_readv", "process_vm_writev",
	"stat", "lstat", "access", "readlink", "newfstatat", "statx", "faccessat", "faccessat2",
	"readlinkat", "getdents", "getdents64", "vfork", "chroot", "pivot_root", "unshare", "seccomp", "dup", "fcntl", "io_submit", "fork",
}

// unrecordedMutation is a call that changes a file or a process and that no
// ptrace handler observes.
type unrecordedMutation struct {
	// Name is the syscall, or the ioctl request for FICLONE.
	Name   string
	Reason string
}

// ptraceUnrecordedMutations lists mutations the ptrace backend has no handler
// for. The syscalls-untraced gap is generated from it, so a receipt says what
// a handler-set reader would otherwise have to know. It must stay disjoint
// from ptraceRecordedSyscalls (the same test). Adding a handler means moving
// the entry across and deleting it here; the test forces both.
//
// Where fanotify is running it may still see the file change (a write-open,
// a modify event); that is a different witness and is not claimed here. This
// list is only about what the ptrace handlers record.
var ptraceUnrecordedMutations = []unrecordedMutation{
	{"truncate", "shrinks or extends a file by path with no open: no open record, no write"},
	{"ftruncate", "resizes a file through a descriptor opened read-write earlier; the resize itself is not a record"},
	{"fallocate", "allocates, punches or zeroes a range through a descriptor; no write record"},
	{"symlink", "creates a link by path; no create record for the link"},
	{"symlinkat", "creates a link by path relative to a descriptor; no create record"},
	{"mknod", "creates a device node, FIFO or file; no create record"},
	{"mknodat", "creates a device node, FIFO or file relative to a descriptor; no create record"},
	{"utimensat", "changes a file's timestamps; no record (also futimesat, utimes, utime)"},
	{"setxattr", "sets an extended attribute (also lsetxattr, fsetxattr); no record"},
	{"removexattr", "removes an extended attribute (also lremovexattr, fremovexattr); no record"},
	{"chown", "changes owner and group by path (also lchown, fchown, fchownat); no record"},
	{"FICLONE", "ioctl(FICLONE) and FICLONERANGE share another file's blocks into this one: a write with no write syscall"},
}

// ptraceUnrecordedLookups are the calls that ask the filesystem about a name or
// a file and that the ptrace handlers do not record (the stat, access, readlink,
// getdents, failed-open and failed-exec lookups of coverage.lookups are the ones
// they do). A build that branches on one of these reads the same read set as one
// that does not, so the gap names them.
var ptraceUnrecordedLookups = []string{
	"getxattr", "lgetxattr", "listxattr", "llistxattr", "statfs", "chdir", "fchdir", "chroot",
	"inotify_add_watch", "name_to_handle_at", "utimensat", "readahead", "fanotify_mark",
}

// ptraceUntracedDetail is the syscalls-untraced gap's text: the prose about
// what the handlers record and approximate, then the generated list of
// mutations they do not see.
func ptraceUntracedDetail() string {
	var b strings.Builder
	b.WriteString("the ptrace backend records execve, execveat, open, creat, openat, openat2, " +
		"open_by_handle_at and the network/file-op syscalls it has handlers for; io_uring is refused (CILOCK_PTRACE_IOURING), " +
		"or, allowed, its file access is not recorded and is counted in io-uring-untraced; an " +
		"execveat through a descriptor or relative path is recorded without its program path; openat2 is refused " +
		"(CILOCK_PTRACE_OPENAT2), or, allowed, counted in open-mode-unproven when it opens read-only; " +
		"these lookups have no handler and are not recorded, so coverage.lookups does not cover them: " +
		strings.Join(ptraceUnrecordedLookups, ", ") + "; " +
		"these mutations have no handler and are not recorded:")
	for i, m := range ptraceUnrecordedMutations {
		if i > 0 {
			b.WriteString(";")
		}
		b.WriteString(" " + m.Name + " (" + m.Reason + ")")
	}
	return b.String()
}
