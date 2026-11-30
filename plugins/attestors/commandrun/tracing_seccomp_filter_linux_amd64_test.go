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

//go:build linux && amd64

package commandrun

import "testing"

// x86_64 syscall numbers, from the kernel's arch/x86/entry/syscalls/syscall_64.tbl,
// written out here and not taken from the constants the trap list uses.
var amd64SyscallNumbers = map[string]uint64{
	"write": 1, "open": 2, "close": 3, "mmap": 9, "mprotect": 10, "pwrite64": 18, "writev": 20,
	"dup2": 33, "sendfile": 40, "socket": 41, "connect": 42, "sendto": 44, "sendmsg": 46,
	"recvmsg": 47, "bind": 49, "clone": 56, "execve": 59, "rename": 82, "mkdir": 83, "rmdir": 84,
	"creat": 85, "link": 86, "unlink": 87, "chmod": 90, "fchmod": 91, "ptrace": 101, "setsid": 112,
	"prctl": 157, "mount": 165, "init_module": 175, "mkdirat": 258, "openat": 257, "unlinkat": 263,
	"renameat": 264, "linkat": 265, "fchmodat": 268, "splice": 275, "dup3": 292, "pwritev": 296,
	"recvmmsg": 299, "open_by_handle_at": 304, "sendmmsg": 307, "setns": 308,
	"process_vm_readv": 310, "process_vm_writev": 311, "finit_module": 313, "renameat2": 316,
	"memfd_create": 319, "execveat": 322, "copy_file_range": 326, "pwritev2": 328,
	"stat": 4, "lstat": 6, "access": 21, "dup": 32, "fork": 57, "vfork": 58, "fcntl": 72, "getdents": 78,
	"readlink": 89, "pivot_root": 155, "chroot": 161, "io_submit": 209, "getdents64": 217, "newfstatat": 262,
	"readlinkat": 267, "faccessat": 269, "unshare": 272, "seccomp": 317, "statx": 332, "faccessat2": 439,
	"io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427, "clone3": 435,
	"close_range": 436, "openat2": 437, "pidfd_getfd": 438, "fchmodat2": 452,
}

// Each entry's number is the syscall its name says. The parity test compares
// names and the semantics test reads numbers from the list itself, so an
// execve entry carrying read's number would pass both and leave execve
// untrapped.
func TestSeccompTrapListNumbersAreTheNamedSyscalls(t *testing.T) {
	for _, s := range ptraceTrapSyscalls() {
		want, ok := amd64SyscallNumbers[s.name]
		switch {
		case s.name == "socketcall":
			// x86_64 has no socketcall: the alias is a number no syscall has.
			if s.nr <= 0xffffffff {
				t.Errorf("socketcall has number %d on x86_64, which has no such syscall", s.nr)
			}
		case !ok:
			t.Errorf("%s is in the trap list but not in this test's table of x86_64 numbers; add it", s.name)
		case s.nr != want:
			t.Errorf("%s is listed with number %d, but it is syscall %d on x86_64", s.name, s.nr, want)
		}
	}
}
