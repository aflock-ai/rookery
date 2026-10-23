// Copyright 2026 TestifySec, Inc.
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

package safefs

import (
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Exec runs the file f refers to, by descriptor: execveat(fd, "",
// AT_EMPTY_PATH) never resolves a name, so what runs is the inode that was
// opened and measured even if its path now names another file. The kernel
// records the file's own path as /proc/self/exe, so the agent's execPath is
// real. f must be an ELF; a #! script would need its fd to survive exec.
// It returns only on failure.
func Exec(f *os.File, argv, env []string) error {
	argvp, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	envp, err := syscall.SlicePtrFromStrings(env)
	if err != nil {
		return err
	}
	empty, _ := syscall.BytePtrFromString("")
	_, _, errno := unix.RawSyscall6(unix.SYS_EXECVEAT, f.Fd(), uintptr(unsafe.Pointer(empty)), // #nosec G103 -- the execveat ABI
		uintptr(unsafe.Pointer(&argvp[0])), uintptr(unsafe.Pointer(&envp[0])), unix.AT_EMPTY_PATH, 0) // #nosec G103
	return fmt.Errorf("execveat %s: %w", f.Name(), errno)
}

// CheckOwned refuses f unless no one but root or uid could have put its bytes
// there: f itself and every directory from / down to it are owned by root or
// uid and writable by neither group nor other. A world-writable directory is
// accepted only when it is sticky and the entry under it is owned by root or
// uid (/tmp). The chain is the real one: it is walked by descriptor from /,
// one component at a time with no symlink, and must end at f's own inode.
func CheckOwned(f *os.File, uid uint32) error {
	real, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd()))) // #nosec G115 -- a descriptor fits an int
	if err != nil || !strings.HasPrefix(real, "/") {
		return fmt.Errorf("%s: cannot name the opened file", f.Name())
	}
	u := owner(uid)
	last, err := walk(real, func(dir, entry *unix.Stat_t, at string) error {
		if !u.guards(dir, entry) {
			return fmt.Errorf("directory %s can be written by a user other than root or uid %d", at, uid)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name(), err)
	}
	mine, err := Stat(f)
	switch {
	case err != nil:
		return err
	case last.Dev != mine.Dev || last.Ino != mine.Ino:
		return fmt.Errorf("%s: the path no longer names the opened file", f.Name())
	case !u.trusts(&last) || last.Mode&0o022 != 0:
		return fmt.Errorf("%s: owned by uid %d or writable by group or other", f.Name(), last.Uid)
	}
	return nil
}

// owner is the agent uid; root is trusted alongside it.
type owner uint32

func (u owner) trusts(st *unix.Stat_t) bool { return st.Uid == 0 || st.Uid == uint32(u) }

// guards reports whether dir keeps everyone but root and u from replacing
// entry. dir must be theirs, since a directory's owner can always replace
// its entries, sticky or not; then it is closed to group and other, or it is
// sticky and entry is theirs.
func (u owner) guards(dir, entry *unix.Stat_t) bool {
	return u.trusts(dir) && (dir.Mode&0o022 == 0 || (dir.Mode&unix.S_ISVTX != 0 && u.trusts(entry)))
}

// walk opens each component of the absolute path real beneath the one before
// it, with no symlink, calls visit with each directory and the entry under
// it, and returns the last entry's stat.
func walk(real string, visit func(dir, entry *unix.Stat_t, at string) error) (unix.Stat_t, error) {
	var parent unix.Stat_t
	dir, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return parent, err
	}
	defer func() { _ = unix.Close(dir) }()
	if err := unix.Fstat(dir, &parent); err != nil {
		return parent, err
	}
	at := "/"
	for _, name := range strings.Split(strings.TrimPrefix(real, "/"), "/") {
		fd, err := openBeneath(dir, name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
		if err != nil {
			return parent, fmt.Errorf("walking %s: %w", name, err)
		}
		_ = unix.Close(dir)
		dir = fd
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return parent, err
		}
		if err := visit(&parent, &st, at); err != nil {
			return parent, err
		}
		parent, at = st, path.Join(at, name)
	}
	return parent, nil
}
