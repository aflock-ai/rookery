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

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// x86_64 also has the legacy open(2) and creat(2).
func openFamilyCases() []openFamilyCase {
	return append(commonOpenFamily(),
		openFamilyCase{name: "open", nr: unix.SYS_OPEN, args: func(p, _, _ uint64) []uint64 { return []uint64{p, unix.O_RDONLY} }},
		openFamilyCase{name: "creat", nr: unix.SYS_CREAT, write: true, args: func(p, _, _ uint64) []uint64 { return []uint64{p, 0o600} }},
	)
}

func openFamilyNames() []string {
	return []string{"openat", "openat2", "open_by_handle_at", "open", "creat"}
}

// openFamilyOpen opens path with the named syscall itself, never through a
// libc wrapper that could substitute openat.
func openFamilyOpen(name, path string) (int, error) {
	p, err := unix.BytePtrFromString(path)
	if err != nil {
		return -1, err
	}
	var fd uintptr
	var errno unix.Errno
	switch name {
	case "open":
		fd, _, errno = unix.Syscall(unix.SYS_OPEN, uintptr(unsafe.Pointer(p)), unix.O_RDONLY, 0)
	case "creat":
		fd, _, errno = unix.Syscall(unix.SYS_CREAT, uintptr(unsafe.Pointer(p)), 0o600, 0)
	default:
		return openFamilyOpenCommon(name, path)
	}
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil //nolint:gosec // a descriptor the kernel returned
}

func openFamilyRegs(nr uint64, args []uint64) unix.PtraceRegs {
	var r unix.PtraceRegs
	r.Orig_rax = nr
	for i, a := range args {
		switch i {
		case 0:
			r.Rdi = a
		case 1:
			r.Rsi = a
		case 2:
			r.Rdx = a
		case 3:
			r.R10 = a
		}
	}
	return r
}

func openFamilyExitRegs(nr, ret uint64) unix.PtraceRegs {
	var r unix.PtraceRegs
	r.Orig_rax = nr
	r.Rax = ret
	return r
}
