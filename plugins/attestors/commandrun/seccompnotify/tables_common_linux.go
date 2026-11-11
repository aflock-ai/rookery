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

package seccompnotify

import "golang.org/x/sys/unix"

// commonTrap is the set both architectures share. io_uring_setup is trapped
// as a gap marker only: ring operations bypass seccomp, so a build that sets
// one up has reads this recorder cannot see.
func commonTrap() []syscallEntry {
	return []syscallEntry{
		{"openat", unix.SYS_OPENAT},
		{"openat2", unix.SYS_OPENAT2},
		{"statx", unix.SYS_STATX},
		{"faccessat", unix.SYS_FACCESSAT},
		{"faccessat2", unix.SYS_FACCESSAT2},
		{"readlinkat", unix.SYS_READLINKAT},
		{"getxattr", unix.SYS_GETXATTR},
		{"lgetxattr", unix.SYS_LGETXATTR},
		{"execve", unix.SYS_EXECVE},
		{"execveat", unix.SYS_EXECVEAT},
		{"getdents64", unix.SYS_GETDENTS64},
		{"chdir", unix.SYS_CHDIR},
		{"io_uring_setup", unix.SYS_IO_URING_SETUP},
	}
}
