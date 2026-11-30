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

// The lookup syscalls the ptrace handlers record (ptrace_lookups_linux.go).
// arm64 has only the *at forms and getdents64; the legacy numbers are above
// any syscall number, so their cases in handleSyscall never match.
const lookupSyscallsSupported = true

const (
	sysStat = 1<<33 + iota
	sysLstat
	sysAccess
	sysReadlink
	sysGetdents
	sysVfork // arm64 has no vfork syscall
	sysFork  // nor a fork
)

const (
	sysNewfstatat = unix.SYS_NEWFSTATAT
	sysStatx      = unix.SYS_STATX
	sysFaccessat  = unix.SYS_FACCESSAT
	sysFaccessat2 = unix.SYS_FACCESSAT2
	sysReadlinkat = unix.SYS_READLINKAT
	sysGetdents64 = unix.SYS_GETDENTS64
)

// struct stat on arm64 (the generic layout): st_mode at 16 (u32), st_size at 48 (i64), 128 bytes.
const (
	statModeOff = 16
	statSizeOff = 48
	statBufLen  = 128
)
