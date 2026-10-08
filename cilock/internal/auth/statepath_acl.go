// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

// The platform-independent half of the CILOCK_STATE_DIR access check on
// Windows (#11672). Windows reports 0777 for every directory, so the Unix
// owner-only mode check says nothing there; the access control is the
// directory's DACL. statepath_acl_windows.go reads the DACL and turns each
// access-allowed entry into an aclEntry; this file decides which entries are
// too broad. The decision is pure so it is tested on every platform, and the
// Windows tests then prove the DACL read against real ACLs on windows-latest.

// File and directory access rights (winnt.h), spelled out so this file builds
// everywhere. Any right below lets a principal read what the store holds, change
// it, or change who may.
const (
	aclFileListDirectory   uint32 = 0x00000001 // FILE_LIST_DIRECTORY, FILE_READ_DATA
	aclFileAddFile         uint32 = 0x00000002 // FILE_ADD_FILE, FILE_WRITE_DATA
	aclFileAddSubdirectory uint32 = 0x00000004 // FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA
	aclFileReadEA          uint32 = 0x00000008
	aclFileWriteEA         uint32 = 0x00000010
	aclFileDeleteChild     uint32 = 0x00000040
	aclDelete              uint32 = 0x00010000
	aclWriteDAC            uint32 = 0x00040000
	aclWriteOwner          uint32 = 0x00080000
	aclGenericAll          uint32 = 0x10000000
	aclGenericWrite        uint32 = 0x40000000
	aclGenericRead         uint32 = 0x80000000

	// aclStoreAccess is every right that exposes or alters the credential store.
	// Traverse, read-attributes, read-control and synchronize alone are not in it:
	// they let a principal see that the directory exists, not what it holds.
	aclStoreAccess = aclFileListDirectory | aclFileAddFile | aclFileAddSubdirectory |
		aclFileReadEA | aclFileWriteEA | aclFileDeleteChild | aclDelete |
		aclWriteDAC | aclWriteOwner | aclGenericAll | aclGenericWrite | aclGenericRead
)

// aclEntry is one access-allowed entry of a DACL.
type aclEntry struct {
	SID  string // the trustee, as a string SID such as S-1-1-0
	Mask uint32 // the access rights granted
}

// firstBroadGrant returns the first entry that gives a principal outside trusted
// any right in aclStoreAccess. Inherit-only entries are included on purpose:
// they do not apply to the directory but the credential files created inside it
// inherit them.
func firstBroadGrant(entries []aclEntry, trusted map[string]bool) (aclEntry, bool) {
	for _, e := range entries {
		if !trusted[e.SID] && e.Mask&aclStoreAccess != 0 {
			return e, true
		}
	}
	return aclEntry{}, false
}
