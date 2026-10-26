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

	"golang.org/x/sys/unix"
)

func init() { readInodeGeneration = inodeGeneration }

// fsIocGetVersion is FS_IOC_GETVERSION, _IOR('v', 1, long), which x/sys/unix
// does not define: FS_IOC_GETFLAGS with the type byte changed (see
// ebpf.inodeGeneration).
const fsIocGetVersion = unix.FS_IOC_GETFLAGS&^0xff00 | 'v'<<8

// inodeGeneration opens the file at path and reports its fileID: dev and ino
// from fstat of the open file, and the i_generation the eBPF tracer reports
// with an open. errNoGeneration, with dev and ino filled in, means the
// filesystem keeps no generation it will report (tmpfs and overlayfs answer
// FS_IOC_GETVERSION with ENOTTY or EOPNOTSUPP). Any other error means the file
// could not be asked (gone, unreadable, a symlink), which identifies nothing.
func inodeGeneration(path string) (fileID, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return fileID{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fileID{}, err
	}
	id, ok := fileIDOf(info)
	if !ok {
		return fileID{}, errors.New("no inode for " + path)
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return fileID{}, err
	}
	var ierr error
	if err := rc.Control(func(fd uintptr) {
		id.gen, ierr = unix.IoctlGetUint32(int(fd), fsIocGetVersion) //nolint:gosec // a descriptor fits an int
	}); err != nil {
		return fileID{}, err
	}
	if errors.Is(ierr, unix.ENOTTY) || errors.Is(ierr, unix.EOPNOTSUPP) || errors.Is(ierr, unix.EINVAL) {
		id.gen = 0
		return id, errNoGeneration
	}
	if ierr != nil {
		return fileID{}, ierr
	}
	return id, nil
}
