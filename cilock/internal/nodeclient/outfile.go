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

//go:build linux || darwin

package nodeclient

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// outfile is the caller's receipt file, claimed before the node is asked.
//
// No unlink is conditional on an inode, so a refusal's cleanup could remove
// a file another process put at the name between the check and the unlink.
// That capability is denied instead: the directory must belong to this user
// and be writable by no one else, and every step goes through a descriptor
// for it held from the start, so a rename of the directory cannot redirect
// the cleanup either. Only this user or root can then replace the file.
type outfile struct {
	dir  *os.File
	name string
	f    *os.File
	st   unix.Stat_t // the inode this process created
}

func claimOutfile(path string) (*outfile, error) {
	dirPath, name := filepath.Split(filepath.Clean(path))
	if dirPath == "" {
		dirPath = "."
	}
	if name == "" || name == "." || name == ".." {
		return nil, fmt.Errorf("outfile %q names no file", path)
	}
	dir, err := os.OpenFile(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0) // #nosec G304 -- the caller names its own outfile; the directory is checked below
	if err != nil {
		return nil, fmt.Errorf("outfile directory: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil { // #nosec G115 -- an fd fits an int
		_ = dir.Close()
		return nil, fmt.Errorf("outfile directory: %w", err)
	}
	if int(st.Uid) != os.Geteuid() || st.Mode&0o022 != 0 {
		_ = dir.Close()
		return nil, fmt.Errorf("outfile directory %s must be yours and writable by no one else", dirPath)
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600) // #nosec G115
	if err != nil {
		_ = dir.Close()
		return nil, fmt.Errorf("outfile: %w (it must not exist)", err)
	}
	f := os.NewFile(uintptr(fd), path) // #nosec G115 -- openat returned a valid fd
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		_ = dir.Close()
		return nil, fmt.Errorf("outfile: %w", err)
	}
	return &outfile{dir: dir, name: name, f: f, st: st}, nil
}

// commit writes the receipt bytes, syncs and closes them. On any failure the
// directory stays open, so discard can still remove the name through it.
func (o *outfile) commit(b []byte) error {
	_, err := o.f.Write(b)
	if err == nil {
		err = o.f.Sync()
	}
	if err = errors.Join(err, o.f.Close()); err != nil {
		return err
	}
	return o.dir.Close()
}

// discard removes the name only while it still names the inode this process
// created, through the held directory.
func (o *outfile) discard() {
	_ = o.f.Close()
	defer func() { _ = o.dir.Close() }()
	var st unix.Stat_t
	if unix.Fstatat(int(o.dir.Fd()), o.name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && // #nosec G115
		st.Dev == o.st.Dev && st.Ino == o.st.Ino {
		_ = unix.Unlinkat(int(o.dir.Fd()), o.name, 0) // #nosec G115
	}
}
