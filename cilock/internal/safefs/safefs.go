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

// Package safefs opens files and makes directories by descriptor, so what is
// read or written is the inode that was checked. The ALPS 2 shim makes every file touch before exec through it
// (plan docs/design/planned/alps2-linux-v5.md §5.3). An openat2 refused with
// ENOSYS, as systemd's RestrictSUIDSGID= does, falls back to openat walks that
// keep what each call's RESOLVE_ flags refuse (fallback.go); any other
// refusal is an error.
package safefs

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// sysOpenat2 is the openat2 system call; a test replaces it to stand in for
// a seccomp filter that refuses it.
var sysOpenat2 = unix.Openat2

// openat2 retries EAGAIN a bounded number of times. openat2(2) returns it
// under RESOLVE_BENEATH when it cannot rule out a ".." escaping; no name
// here has a "..", so this is a guard, not a race defence.
func openat2(dir int, name string, how *unix.OpenHow) (int, error) {
	for i := 0; ; i++ {
		fd, err := sysOpenat2(dir, name, how)
		if !errors.Is(err, unix.EAGAIN) || i == 8 {
			return fd, err
		}
	}
}

// OpenExecutable opens name for reading and returns it only when the inode
// is a regular file with an execute bit. Ordinary symlinks are followed
// (usr-merge /bin and npm bins are symlinks; what is read is the target),
// /proc magic links are not. O_NONBLOCK makes the open of a FIFO return at
// once, so the fstat can refuse it instead of the shim stalling. Where
// openat2 is ENOSYS, openNoMagic stands in for RESOLVE_NO_MAGICLINKS.
func OpenExecutable(name string) (*os.File, error) {
	const flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY
	fd, err := openat2(unix.AT_FDCWD, name, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_NO_MAGICLINKS})
	if errors.Is(err, unix.ENOSYS) {
		fd, err = openNoMagic(name, flags)
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s is not an executable regular file", name)
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	return os.NewFile(uintptr(fd), name), nil // #nosec G115 -- a descriptor fits a uintptr
}

// Identity is what an inode looked like when it was measured. ctime is the
// field that matters: no unprivileged caller can set it, and a rename or an
// in-place write moves it, so an inode put aside and brought back with the
// same dev and ino still differs.
type Identity struct {
	Dev, Ino     uint64
	Size         int64
	Ctime, Mtime unix.Timespec
}

// Stat reads f's identity through its descriptor.
func Stat(f *os.File) (Identity, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil { // #nosec G115 -- a descriptor fits an int
		return Identity{}, err
	}
	return Identity{Dev: st.Dev, Ino: st.Ino, Size: st.Size, Ctime: st.Ctim, Mtime: st.Mtim}, nil
}

// Dir is a directory held open by descriptor. Copies share one *os.File, so
// a second Close never closes a number the process has since reused.
type Dir struct{ f *os.File }

func newDir(fd int, name string) Dir {
	return Dir{os.NewFile(uintptr(fd), name)} // #nosec G115 -- a descriptor fits a uintptr
}

// OpenDir opens the directory name. The shim passes "." for the unit's
// WorkingDirectory, which systemd set before the shim ran.
func OpenDir(name string) (Dir, error) {
	fd, err := unix.Open(name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return Dir{}, fmt.Errorf("open %s: %w", name, err)
	}
	return newDir(fd, name), nil
}

// Close releases the descriptor.
func (d Dir) Close() error { return d.f.Close() }

// Fd is the descriptor, for openat-family calls under d.
func (d Dir) Fd() int { return int(d.f.Fd()) } // #nosec G115 -- a descriptor fits an int

// LaunchDir is <workspace>/.cilock/launches/<id>, which this process made.
type LaunchDir struct {
	Dir
	parent Dir // .cilock/launches
	name   string
}

// MakeLaunchDir makes or reuses .cilock and .cilock/launches under d, then
// makes launches/<id>, which must not exist. d and each of those, checked on
// its descriptor, must be a directory owned by root or this uid that group
// and other cannot write, so no other user can rename or replace an entry
// between a mkdir and its open. d is refused before anything is made, never
// chmod'ed. Children open beneath their parent with no symlink or mount
// crossing; <id> is owner-only. A refusal removes nothing. Root and this
// uid can still replace entries: out of scope (plan D4).
func (d Dir) MakeLaunchDir(id string) (LaunchDir, error) {
	if !oneComponent(id) {
		return LaunchDir{}, fmt.Errorf("launch id %q is not one path component", id)
	}
	if err := d.closed("workspace " + d.f.Name()); err != nil {
		return LaunchDir{}, err
	}
	cilock, err := d.child(".cilock", true)
	if err != nil {
		return LaunchDir{}, err
	}
	defer func() { _ = cilock.Close() }()
	launches, err := cilock.child("launches", true)
	if err != nil {
		return LaunchDir{}, err
	}
	dir, err := launches.child(id, false)
	if err == nil {
		if err = unix.Fchmod(dir.Fd(), 0o700); err != nil {
			_ = dir.Close()
			err = fmt.Errorf("chmod %s: %w; left it in place", id, err)
		}
	}
	if err != nil {
		_ = launches.Close()
		return LaunchDir{}, err
	}
	return LaunchDir{Dir: dir, parent: launches, name: id}, nil
}

// Remove deletes the launch directory with one rmdir of its name and
// releases both descriptors. It is for a launch refused before anything was
// written into the directory; a non-empty one fails ENOTEMPTY and is kept.
// Linux has no rmdir conditional on the inode, so an empty directory a
// same-uid process put at the name is what gets removed (plan D4).
func (l LaunchDir) Remove() error {
	err := unix.Unlinkat(l.parent.Fd(), l.name, unix.AT_REMOVEDIR)
	if cerr := l.Close(); err == nil {
		err = cerr
	}
	return err
}

// Close releases both descriptors and keeps the directory.
func (l LaunchDir) Close() error {
	err := l.Dir.Close()
	if perr := l.parent.Close(); err == nil {
		err = perr
	}
	return err
}

// child makes name under d (an existing one is accepted only when mayExist)
// and opens it. One it refuses is left in place: no fd proves it is the one
// mkdirat made, so removing it could remove someone else's.
func (d Dir) child(name string, mayExist bool) (Dir, error) {
	err := unix.Mkdirat(d.Fd(), name, 0o700)
	if err != nil && (!mayExist || !errors.Is(err, unix.EEXIST)) {
		return Dir{}, fmt.Errorf("mkdir %s: %w", name, err)
	}
	fd, err := openBeneath(d.Fd(), name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return Dir{}, fmt.Errorf("open %s: %w", name, err)
	}
	c := newDir(fd, name)
	if err = c.closed(name); err != nil {
		_ = c.Close()
		return Dir{}, fmt.Errorf("open %s: %w; left it in place", name, err)
	}
	return c, nil
}

// closed refuses d, by its descriptor, unless it is a directory only root
// or this process's uid can change entries in, naming its owner and mode.
func (d Dir) closed(what string) error {
	var st unix.Stat_t
	if err := unix.Fstat(d.Fd(), &st); err != nil {
		return fmt.Errorf("stat %s: %w", what, err)
	}
	owner := st.Uid == 0 || st.Uid == uint32(os.Geteuid()) // #nosec G115 -- a uid fits
	if st.Mode&unix.S_IFMT == unix.S_IFDIR && owner && st.Mode&0o022 == 0 {
		return nil
	}
	return fmt.Errorf("%s (uid %d, mode %#o) is not a directory closed to every user but root and uid %d",
		what, st.Uid, st.Mode&0o7777, os.Geteuid())
}
