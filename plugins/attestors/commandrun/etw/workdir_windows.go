//go:build windows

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

package etw

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// What a SYSTEM caller's build can use. The build runs as LocalService with its user SID
// deny-only (token_windows.go), because the default ETW session security names the LocalService
// SID and a plain LocalService token could stop any session on the host. So an entry in a file's
// access list that names LocalService does not reach it; what reaches it is what a directory grants
// to the groups the token holds (Users, Authenticated Users, Everyone).
//
// cilock does not change anyone's access list to make a directory usable. It asked Windows, and
// refused when the answer was no: a per-run grant to the build's logon SID was built, hardened
// through review rounds 32 to 34 and removed (Cole, 2026-12-09, after eight critical findings in
// the same mechanism: it edits, as SYSTEM, the access lists of a tree the build's author controls).
// Its replacement is a private per-run copy of the workspace (#25530). Nothing in this package reads
// or changes a descriptor through a pathname (TestNoPathTakingSecurityCalls), and nothing changes
// one at all.

const (
	accReadControl = 0x00020000
	accReadAttrs   = 0x00000080
	// accReadData is FILE_READ_DATA, and FILE_LIST_DIRECTORY on a directory. A handle opened with
	// only descriptor and attribute access takes no part in share-mode checks (run 51), so a handle
	// that must not be renamed or removed while it is open asks for it. Nothing is read through it.
	accReadData = 0x00000001
)

// heldDir is a directory opened for reading its descriptor: no link followed at its last component,
// its final path compared with the path asked for (a link anywhere above makes them differ), a
// share or a volume root refused. Only its descriptor is ever read through the handle.
type heldDir struct {
	h    windows.Handle
	path string
	c    *chain // the volume root and every directory down to this one, held
}

func openHeldDir(dir string, access uint32) (*heldDir, error) {
	_, comps, ok := SplitExtended(dir)
	if !ok || len(comps) == 0 {
		return nil, fmt.Errorf("%q is not a directory below a volume root: %w", dir, ErrUnsupportedPath)
	}
	if err := LaunchPathSyntax(dir); err != nil {
		return nil, err
	}
	// Each component is opened relative to the one above it (walkOpen): the build's author cannot
	// swap a link in above the directory between a check and this open and have cilock, as SYSTEM,
	// follow it to a share.
	c, err := walkOpen(dir, walkOpts{access: access | accReadAttrs | accReadData, share: windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE, kind: walkDir})
	if err != nil {
		return nil, err
	}
	return &heldDir{h: c.leaf(), path: dir, c: c}, nil
}

func (d *heldDir) close() {
	if d != nil && d.c != nil {
		d.c.close()
		d.c, d.h = nil, 0
	}
}

// sd reads the descriptor through the handle.
func (d *heldDir) sd(info windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.GetSecurityInfo(d.h, windows.SE_FILE_OBJECT, info)
	if err != nil {
		return nil, fmt.Errorf("GetSecurityInfo(%s): %w", d.path, err)
	}
	return sd, nil
}

// ErrKeyReadable is why the build is not started: its token can read a file the signer's key
// material lives in, as the file's own access list says, so the build could forge attestations.
var ErrKeyReadable = errors.New("key-readable: the build's token may read the signer's key material")

// ErrWorkdirNotUsable is why the build is not started: its token may not read, execute and write
// the working directory, and cilock changes no access list to make it so.
var ErrWorkdirNotUsable = errors.New("workdir-not-usable: the build's token may not use the working directory")

// CheckBuildAccess is what a SYSTEM caller's build needs before it starts, and it only ever
// refuses. First the signer's key material (the protect paths) must be files the build's token may
// NOT read: each is opened once and AccessChecked against its own access list through that handle,
// so a link in the path does not hide it, a file that is not there is refused (it is not known to be
// unreadable), and nothing is decided from path strings. Then the working directory must be one the
// token may read, execute and write, asked of Windows the way the file system asks. No access list is
// changed.
func CheckBuildAccess(tok windows.Token, dir string, protect []string) error {
	h, err := HoldBuildAccess(tok, dir, protect)
	h.Close()
	return err
}

// KeyHold keeps the signer's key files, and every directory above them, open (shared for read and
// write, never for delete) so that none of them can be renamed, replaced or deleted while it is
// held: a build that holds rename rights on a directory of the chain cannot move it between this
// check and its own end (review round 38, C1). The caller closes it after the build job has ended.
type KeyHold struct{ keys []*heldKey }

// Close releases every handle; it is safe on a nil hold and idempotent.
func (h *KeyHold) Close() {
	if h != nil {
		closeKeys(h.keys)
		h.keys = nil
	}
}

// HoldBuildAccess is CheckBuildAccess that keeps the key files and their directories open: the
// returned hold is non-nil only when the check passed, and the caller closes it once the build
// has ended.
func HoldBuildAccess(tok windows.Token, dir string, protect []string) (*KeyHold, error) {
	keys, err := openKeys(protect)
	if err != nil {
		return nil, err
	}
	if err := keysUnreadable(tok, keys, dir); err != nil {
		closeKeys(keys)
		return nil, err
	}
	d, err := openHeldDir(dir, accReadControl)
	if err != nil {
		closeKeys(keys)
		return nil, err
	}
	defer d.close()
	if err := d.canUse(tok); err != nil {
		closeKeys(keys)
		return nil, fmt.Errorf("%w: %v", ErrWorkdirNotUsable, err)
	}
	return &KeyHold{keys: keys}, nil
}
