// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux

package commandrun

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func init() {
	readInodeGeneration = inodeGeneration
	readFileGeneration = readGeneration
	openIdentity = openNoFollow
	readFileBirth = fileBirth
}

// fileBirth is the birth time of the file at path (following a symlink, as
// the stat the caller compares with does), and false where it cannot be read.
func fileBirth(path string) (time.Time, bool) {
	var stx unix.Statx_t
	if unix.Statx(unix.AT_FDCWD, osPath(path), 0, unix.STATX_BTIME, &stx) != nil || stx.Mask&unix.STATX_BTIME == 0 {
		return time.Time{}, false
	}
	return time.Unix(stx.Btime.Sec, int64(stx.Btime.Nsec)), true
}

// fsIocGetVersion is FS_IOC_GETVERSION, _IOR('v', 1, long), which x/sys/unix
// does not define: FS_IOC_GETFLAGS with the type byte changed (see
// ebpf.inodeGeneration).
const fsIocGetVersion = unix.FS_IOC_GETFLAGS&^0xff00 | 'v'<<8

// inodeGeneration opens the file at path and reports its fileID: dev and ino
// from fstat of the open file, and the i_generation the eBPF tracer reports
// with an open. errNoGeneration, with dev and ino filled in, means the
// filesystem keeps no generation of its own that it will report (fileGeneration).
// Any other error means the file could not be asked (gone, unreadable, a
// symlink), which identifies nothing.
func inodeGeneration(path string) (fileID, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return fileID{}, err
	}
	defer func() { _ = f.Close() }()
	return fileGeneration(f)
}

// openNoFollow opens path read-only without following a final symlink,
// blocking on a FIFO, or taking a controlling terminal. path is a recorded
// one, in sanitizePath's form, as is every path fileBirth is handed.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(osPath(path), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0) //nolint:gosec // G304: the path is one the tracee wrote
}

// fileGeneration is inodeGeneration for a file already open (through
// readFileGeneration), for callers that compare one fileID.
func fileGeneration(f *os.File) (fileID, error) {
	g, err := readFileGeneration(f)
	return g.id, err
}

// readGeneration reads the open file's dev and ino from its fstat and its
// generation from FS_IOC_GETVERSION; where the filesystem has no such ioctl
// (tmpfs, overlayfs: ENOTTY or EOPNOTSUPP), from its file handle
// (handleGeneration). errNoGeneration, with dev and ino filled in and source
// genSourceNone, means neither gave one (overlayfs, whose handle names
// another filesystem's inode; a filesystem with no export operations).
func readGeneration(f *os.File) (generation, error) {
	info, err := f.Stat()
	if err != nil {
		return generation{}, err
	}
	id, ok := fileIDOf(info)
	if !ok {
		return generation{}, errors.New("no inode for " + f.Name())
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return generation{}, err
	}
	var ierr error
	var g generation
	if err := rc.Control(func(fd uintptr) {
		id.gen, ierr = unix.IoctlGetUint32(int(fd), fsIocGetVersion) //nolint:gosec // a descriptor fits an int
		if errors.Is(ierr, unix.ENOTTY) || errors.Is(ierr, unix.EOPNOTSUPP) || errors.Is(ierr, unix.EINVAL) {
			g, ierr = handleGeneration(int(fd), id.ino, isTmpfs(int(fd))) //nolint:gosec // as above
		}
	}); err != nil {
		return generation{}, err
	}
	switch {
	case errors.Is(ierr, errNoGeneration):
		id.gen = 0
		return generation{id: id, source: genSourceNone}, ierr
	case ierr != nil:
		return generation{}, ierr
	case g.source != "":
		g.id.dev = id.dev
		return g, nil
	}
	return generation{id: id, source: genSourceIoctl}, nil
}
