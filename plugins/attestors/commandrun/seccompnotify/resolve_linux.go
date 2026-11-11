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

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	atFDCWD     = -100
	atEmptyPath = 0x1000
)

// spec says where a trapped syscall keeps its path. Register arguments are
// not racy; only what they point at is.
type spec struct {
	kind     string // open, stat, access, readlink, xattr, exec, chdir, list, gap
	dirfd    int    // argument index of the dirfd, -1 when the path is absolute-or-cwd
	path     int    // argument index of the path pointer, -1 for getdents (a fd)
	flags    int    // argument index of open/at flags, -1 when none
	openHow  bool   // openat2: flags live in struct open_how at args[flags]
	write    bool   // creat: always a write open
	emptyArg int    // argument index holding AT_EMPTY_PATH, -1 when none
}

var specs = map[string]spec{
	"open":           {kind: "open", dirfd: -1, path: 0, flags: 1, emptyArg: -1},
	"creat":          {kind: "open", dirfd: -1, path: 0, flags: -1, write: true, emptyArg: -1},
	"openat":         {kind: "open", dirfd: 0, path: 1, flags: 2, emptyArg: -1},
	"openat2":        {kind: "open", dirfd: 0, path: 1, flags: 2, openHow: true, emptyArg: -1},
	"stat":           {kind: "stat", dirfd: -1, path: 0, flags: -1, emptyArg: -1},
	"lstat":          {kind: "stat", dirfd: -1, path: 0, flags: -1, emptyArg: -1},
	"newfstatat":     {kind: "stat", dirfd: 0, path: 1, flags: -1, emptyArg: 3},
	"statx":          {kind: "stat", dirfd: 0, path: 1, flags: -1, emptyArg: 2},
	"access":         {kind: "access", dirfd: -1, path: 0, flags: -1, emptyArg: -1},
	"faccessat":      {kind: "access", dirfd: 0, path: 1, flags: -1, emptyArg: -1},
	"faccessat2":     {kind: "access", dirfd: 0, path: 1, flags: -1, emptyArg: 3},
	"readlink":       {kind: "readlink", dirfd: -1, path: 0, flags: -1, emptyArg: -1},
	"readlinkat":     {kind: "readlink", dirfd: 0, path: 1, flags: -1, emptyArg: -1},
	"getxattr":       {kind: "xattr", dirfd: -1, path: 0, flags: -1, emptyArg: -1},
	"lgetxattr":      {kind: "xattr", dirfd: -1, path: 0, flags: -1, emptyArg: -1},
	"execve":         {kind: "exec", dirfd: -1, path: 0, flags: -1, emptyArg: -1},
	"execveat":       {kind: "exec", dirfd: 0, path: 1, flags: -1, emptyArg: 4},
	"chdir":          {kind: "chdir", dirfd: -1, path: 0, flags: -1, emptyArg: -1},
	"getdents":       {kind: "list", dirfd: -1, path: -1, flags: -1, emptyArg: -1},
	"getdents64":     {kind: "list", dirfd: -1, path: -1, flags: -1, emptyArg: -1},
	"io_uring_setup": {kind: "gap", dirfd: -1, path: -1, flags: -1, emptyArg: -1},
}

// Flags that make an open a write: O_WRONLY|O_RDWR (the access mode), O_CREAT,
// O_TRUNC, O_APPEND, and O_TMPFILE. O_TMPFILE contains the O_DIRECTORY bit, so
// it is compared whole: a plain directory open is a read.
const (
	openWriteMask = 0x3 | 0o100 | 0o1000 | 0o2000
	oTmpfile      = 0o20200000
)

func isWriteOpen(flags uint64) bool {
	return flags&openWriteMask != 0 || flags&oTmpfile == oTmpfile
}

// resolve makes p absolute against base (the tracee's cwd or a dirfd's target)
// and removes "." and "..". It does not follow the final component: the
// recorder names the path the command asked for, and the hasher resolves it.
// A ".." is the exception. The kernel follows a symlink before applying "..",
// so /w/link/.. is the parent of link's target, not /w. When the prefix exists
// it is resolved for that step; when it does not, the open fails anyway and
// the lexical parent is the best name for the probe.
func resolve(base, p string) string {
	full := p
	if !filepath.IsAbs(p) {
		full = base + "/" + p
	}
	cur := "/"
	for _, c := range strings.Split(full, "/") {
		switch c {
		case "", ".":
		case "..":
			if real, err := filepath.EvalSymlinks(cur); err == nil {
				cur = real
			}
			cur = filepath.Dir(cur)
		default:
			cur = filepath.Join(cur, c)
		}
	}
	return cur
}

// procLink reads /proc/<pid>/<what> (cwd or fd/N), the target a relative path
// is anchored to.
func procLink(pid int, what string) (string, error) {
	return os.Readlink("/proc/" + strconv.Itoa(pid) + "/" + what)
}

// readString reads a NUL-terminated string from the tracee, one page at a time
// so a string ending near an unmapped page still reads.
func readString(pid int, addr uint64) (string, error) {
	const max = 4096
	buf := make([]byte, 0, 256)
	for len(buf) < max {
		n := 4096 - int((addr+uint64(len(buf)))&4095)
		if left := max - len(buf); n > left {
			n = left // a chunk must not carry the string past the limit
		}
		chunk := make([]byte, n)
		li := []unix.Iovec{{Base: &chunk[0]}}
		li[0].SetLen(n)
		ri := []unix.RemoteIovec{{Base: uintptr(addr) + uintptr(len(buf)), Len: n}}
		got, err := unix.ProcessVMReadv(pid, li, ri, 0)
		if err != nil {
			return "", err
		}
		if got <= 0 {
			return "", unix.EFAULT
		}
		for i := 0; i < got; i++ {
			if chunk[i] == 0 {
				return string(append(buf, chunk[:i]...)), nil
			}
		}
		buf = append(buf, chunk[:got]...)
	}
	return "", unix.ENAMETOOLONG
}

// notifPath returns the absolute path a notification names.
func notifPath(pid int, args [6]uint64, sp spec) (string, error) {
	if sp.path < 0 { // getdents: the directory is a descriptor
		return procLink(pid, "fd/"+strconv.Itoa(int(int32(args[0]))))
	}
	p, err := readString(pid, args[sp.path])
	if err != nil {
		return "", err
	}
	dirfd := atFDCWD
	if sp.dirfd >= 0 {
		dirfd = int(int32(args[sp.dirfd]))
	}
	if p == "" {
		if sp.emptyArg < 0 || args[sp.emptyArg]&atEmptyPath == 0 {
			return "", nil
		}
		if dirfd == atFDCWD {
			return procLink(pid, "cwd")
		}
		return procLink(pid, "fd/"+strconv.Itoa(dirfd))
	}
	if len(p) > 0 && p[0] == '/' {
		return resolve("", p), nil
	}
	anchor := "cwd"
	if dirfd != atFDCWD {
		anchor = "fd/" + strconv.Itoa(dirfd)
	}
	base, err := procLink(pid, anchor)
	if err != nil {
		return "", err
	}
	return resolve(base, p), nil
}

// readU64 reads one little-endian u64 from the process at addr.
func readU64(pid int, addr uint64) (uint64, error) {
	var b [8]byte
	li := []unix.Iovec{{Base: &b[0]}}
	li[0].SetLen(8)
	got, err := unix.ProcessVMReadv(pid, li, []unix.RemoteIovec{{Base: uintptr(addr), Len: 8}}, 0)
	if err != nil {
		return 0, err
	}
	if got != 8 {
		return 0, unix.EFAULT
	}
	return *(*uint64)(unsafe.Pointer(&b[0])), nil
}
