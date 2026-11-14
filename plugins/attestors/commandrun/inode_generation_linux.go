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
		id.gen, g, ierr = descriptorGeneration(int(fd), id.ino) //nolint:gosec // a descriptor fits an int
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

// descriptorGeneration reads fd's generation from FS_IOC_GETVERSION into gen,
// or, where the filesystem has no such ioctl (tmpfs, overlayfs: ENOTTY or
// EOPNOTSUPP), from its file handle into g (handleGeneration). ino is fd's
// st_ino, which the handle must carry.
func descriptorGeneration(fd int, ino uint64) (gen uint32, g generation, err error) {
	gen, err = unix.IoctlGetUint32(fd, fsIocGetVersion)
	if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
		g, err = handleGeneration(fd, ino, isTmpfs(fd))
	}
	return gen, g, err
}

// fdGeneration is the fanotify handler's FileGeneration: the generation of
// the descriptor it hashed, whose st_ino is ino, as readGeneration reads one,
// and false where the filesystem gives none, the descriptor could not be
// asked, or the generation is one an outsider can set (generationFixed).
func fdGeneration(fd int, ino uint64) (uint32, bool) {
	var st unix.Statfs_t
	if unix.Fstatfs(fd, &st) != nil || !generationFixed(uint64(st.Type)) { //nolint:gosec,unconvert // Type's width and sign differ across GOARCH
		return 0, false
	}
	gen, g, err := descriptorGeneration(fd, ino)
	switch {
	case err != nil:
		return 0, false
	case g.source != "":
		return g.id.gen, g.id.gen != 0
	}
	return gen, gen != 0
}

// fdAnyGeneration is the i_generation of fd whatever its filesystem, as the
// eBPF tracer reads it with every open and write: a close-write record names
// its file by it (rule 2, #18055). On ext4 an owner can set it, which is why
// fdGeneration does not take it there; a verifier takes a close-write record
// only for a generation the born ledger credited build-written, and the
// ledger taints any task's FS_IOC_SETVERSION, so a set generation never
// reaches that rule.
func fdAnyGeneration(fd int, ino uint64) (uint32, bool) {
	gen, g, err := descriptorGeneration(fd, ino)
	switch {
	case err != nil:
		return 0, false
	case g.source != "":
		return g.id.gen, g.id.gen != 0
	}
	return gen, gen != 0
}

// xfsSuperMagic is xfs's statfs f_type (XFS_SUPER_MAGIC).
const xfsSuperMagic = 0x58465342

// generationFixed reports whether a generation read on a filesystem of this
// statfs type names one inode: xfs and tmpfs assign it at creation and
// implement no FS_IOC_SETVERSION. On ext2/3/4, and on anything not listed, it
// is not taken: FS_IOC_SETVERSION sets it through any descriptor the owner
// holds (ext2, and ext4 without metadata_csum), so an outsider who creates a
// file on a freed inode number within one birth-time tick can give it the
// generation of the file the build hashed, and the digest would be tied to
// bytes it is not of (Codex on #17971). The born ledger refuses the same
// generations for the same reason (born_key_of in
// ebpf/bpf/openat_kprobe.bpf.c keys ext2/3/4 by dev and ino alone).
func generationFixed(fsType uint64) bool {
	return fsType == xfsSuperMagic || fsType == tmpfsSuperMagic
}
