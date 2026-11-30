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

// The lookup syscalls the ptrace handlers record (ptrace_lookups_linux.go).
// amd64 has the legacy path forms beside the *at ones.
const lookupSyscallsSupported = true

const (
	sysStat       = unix.SYS_STAT
	sysLstat      = unix.SYS_LSTAT
	sysAccess     = unix.SYS_ACCESS
	sysReadlink   = unix.SYS_READLINK
	sysGetdents   = unix.SYS_GETDENTS
	sysNewfstatat = unix.SYS_NEWFSTATAT
	sysStatx      = unix.SYS_STATX
	sysFaccessat  = unix.SYS_FACCESSAT
	sysFaccessat2 = unix.SYS_FACCESSAT2
	sysReadlinkat = unix.SYS_READLINKAT
	sysGetdents64 = unix.SYS_GETDENTS64
	sysVfork      = unix.SYS_VFORK
	sysFork       = unix.SYS_FORK
)

// struct stat on x86_64: st_mode at 24 (u32), st_size at 48 (i64), 144 bytes.
const (
	statModeOff = 24
	statSizeOff = 48
	statBufLen  = 144
)
