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
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

// A file handle (name_to_handle_at) is the filesystem's own name for an
// inode, and every encoder this package reads puts the inode's i_generation
// in it: the number the eBPF write hooks report, on a filesystem with no
// FS_IOC_GETVERSION (tmpfs). overlayfs's handle (OVL_FILEID_V1) wraps
// another filesystem's and is not read here: it stays errNoGeneration.
//
// AT_HANDLE_FID (6.5+) asks for a handle that identifies the file and need
// not be decodable. An older kernel answers EINVAL to the flag, and the call
// is repeated without it.
const atHandleFID = 0x200

// nameToHandleAt is name_to_handle_at(2); a variable so tests can play a
// kernel that lacks AT_HANDLE_FID.
var nameToHandleAt = unix.NameToHandleAt

// File handle types (enum fid_type in the kernel headers; overlayfs.h for OVL).
const (
	fileIDIno32Gen        = 0x1  // generic, ext4: {u32 ino, u32 gen}; shmem: {u32 gen, u32 ino_lo, u32 ino_hi}
	fileIDIno32GenParent  = 0x2  // the same, then the parent's
	fileIDBtrfs           = 0x4d // btrfs: packed {u64 objectid, u64 root, u32 gen}
	fileIDBtrfsParent     = 0x4e
	fileIDBtrfsParentRoot = 0x4f
	fileIDIno64Gen        = 0x81 // xfs: {u64 ino, u32 gen}
	fileIDIno64GenParent  = 0x82
	tmpfsSuperMagic       = 0x01021994
)

// handleGeneration reads the generation of the open file fd, whose st_ino is
// ino, from its file handle. tmpfs says the filesystem is tmpfs (statfs),
// whose handle has its own layout under the generic type.
func handleGeneration(fd int, ino uint64, tmpfs bool) (generation, error) {
	h, _, err := nameToHandleAt(fd, "", unix.AT_EMPTY_PATH|atHandleFID)
	if errors.Is(err, unix.EINVAL) {
		h, _, err = nameToHandleAt(fd, "", unix.AT_EMPTY_PATH)
	}
	if err != nil {
		// EOPNOTSUPP: no export operations. EINVAL: neither form taken.
		// Any other failure names nothing either.
		return generation{}, errNoGeneration
	}
	return decodeHandleGeneration(h.Type(), h.Bytes(), tmpfs, ino)
}

// decodeHandleGeneration decodes a file handle of type typ and bytes b, of a
// file whose st_ino is ino. The inode number the handle carries must be ino,
// or the handle is not read as this file's (a layout guessed wrong):
// errNoGeneration.
func decodeHandleGeneration(typ int32, b []byte, tmpfs bool, ino uint64) (generation, error) {
	got, gen, ok := decodeFid(typ, b, tmpfs)
	if !ok || got != ino {
		return generation{}, errNoGeneration
	}
	return generation{id: fileID{ino: ino, gen: gen}, source: genSourceHandle}, nil
}

// decodeFid reads the inode number and generation out of a filesystem's own
// handle. Fields are in the kernel's byte order.
func decodeFid(typ int32, b []byte, shmem bool) (ino uint64, gen uint32, ok bool) {
	ne := binary.NativeEndian
	switch typ {
	case fileIDIno32Gen, fileIDIno32GenParent:
		if shmem {
			if len(b) < 12 {
				return 0, 0, false
			}
			return uint64(ne.Uint32(b[4:])) | uint64(ne.Uint32(b[8:]))<<32, ne.Uint32(b[0:]), true
		}
		if len(b) < 8 {
			return 0, 0, false
		}
		return uint64(ne.Uint32(b[0:])), ne.Uint32(b[4:]), true
	case fileIDIno64Gen, fileIDIno64GenParent:
		if len(b) < 12 {
			return 0, 0, false
		}
		return ne.Uint64(b[0:]), ne.Uint32(b[8:]), true
	case fileIDBtrfs, fileIDBtrfsParent, fileIDBtrfsParentRoot:
		if len(b) < 20 {
			return 0, 0, false
		}
		return ne.Uint64(b[0:]), ne.Uint32(b[16:]), true
	}
	return 0, 0, false
}

// isTmpfs reports whether fd is on tmpfs (statfs magic).
func isTmpfs(fd int) bool {
	var st unix.Statfs_t
	return unix.Fstatfs(fd, &st) == nil && uint64(st.Type) == tmpfsSuperMagic //nolint:gosec,unconvert // Type's width and sign differ across GOARCH
}
