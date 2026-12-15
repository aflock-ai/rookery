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
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procAccessCheck = advapi32.NewProc("AccessCheck")

type genericMapping struct{ Read, Write, Execute, All uint32 }

// File access rights as the specific bits FILE_GENERIC_READ, _WRITE and _EXECUTE are.
const (
	accRead    = 0x120089
	accWrite   = 0x120116
	accExecute = 0x1200A0
)

// accessCheck asks Windows whether tok may have the access in want to an object with the
// descriptor sd (which must carry owner, group and DACL): the check the file system itself
// makes, so a deny-only SID, every group the token holds and a grant to its logon SID are all
// counted, and nothing is decided from a path.
func accessCheck(tok windows.Token, sd *windows.SECURITY_DESCRIPTOR, want uint32) (bool, error) {
	var imp windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE|windows.TOKEN_DUPLICATE, nil,
		windows.SecurityIdentification, windows.TokenImpersonation, &imp); err != nil {
		return false, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer func() { _ = imp.Close() }()
	gm := genericMapping{Read: accRead, Write: accWrite, Execute: accExecute, All: 0x1F01FF}
	priv := make([]byte, 64)
	privLen := uint32(len(priv))
	var granted, status uint32
	r, _, e := procAccessCheck.Call(uintptr(unsafe.Pointer(sd)), uintptr(imp), uintptr(want), uintptr(unsafe.Pointer(&gm)),
		uintptr(unsafe.Pointer(&priv[0])), uintptr(unsafe.Pointer(&privLen)), uintptr(unsafe.Pointer(&granted)), uintptr(unsafe.Pointer(&status)))
	if r == 0 {
		return false, fmt.Errorf("AccessCheck: %w", e)
	}
	return status != 0, nil
}

// infoForAccessCheck is what AccessCheck needs of a descriptor to answer as the file system
// does: owner, group, DACL, and the mandatory label, without which a high-integrity object's
// no-write-up rule is not applied and a medium build token reads as able to write it.
const infoForAccessCheck = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION |
	windows.LABEL_SECURITY_INFORMATION

// canUse is nil when tok may read, execute and write the held directory, and otherwise
// names what it may not. The descriptor is read once and all three are asked of that snapshot,
// so a change between reads cannot make each answer yes from a different access list.
func (d *heldDir) canUse(tok windows.Token) error {
	sd, err := d.sd(infoForAccessCheck)
	if err != nil {
		return err
	}
	var missing []string
	for _, c := range []struct {
		name string
		want uint32
	}{{"read", accRead}, {"execute", accExecute}, {"write", accWrite}} {
		ok, err := accessCheck(tok, sd, c.want)
		if err != nil {
			return err
		}
		if !ok {
			missing = append(missing, c.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("the build's token may not %v %s", missing, d.path)
	}
	return nil
}

// BuildCanUse asks Windows, with the build token, whether the build may read, execute and
// write dir: the access check the file system would make, on the descriptor of the directory
// opened by its own handle. It reads nothing in the directory.
func BuildCanUse(tok windows.Token, dir string) error {
	d, err := openHeldDir(dir, accReadControl)
	if err != nil {
		return err
	}
	defer d.close()
	return d.canUse(tok)
}

// heldKey is a file of the signer's key material, opened once and held: only its descriptor
// is read through the handle (its data never is; read-data is requested so the share mode
// applies), it is shared for read and write but not delete, so it cannot be renamed or removed
// while held, and every check and re-check is made on that
// object, never on whatever a path leads to at the moment. A key that cannot be opened is not
// known to be unreadable, and is refused.
type heldKey struct {
	h     windows.Handle
	path  string
	final string
	c     *chain
}

func openHeldKey(path string) (*heldKey, error) {
	// Opened through walkOpen: a link anywhere in the path is refused (pass the real path), and none
	// is followed to a share by this open.
	c, err := walkOpen(path, walkOpts{access: accReadControl | accReadAttrs | accReadData, share: windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE, kind: walkFile})
	if err != nil {
		return nil, fmt.Errorf("could not open %s to check who may read it (a key that cannot be checked is not known to be unreadable; a key path must name the file itself, through no link): %w", path, err)
	}
	k := &heldKey{h: c.leaf(), path: path, c: c}
	buf := make([]uint16, 32768)
	if n, ferr := windows.GetFinalPathNameByHandle(k.h, &buf[0], uint32(len(buf)), 0); ferr == nil && n > 0 && int(n) < len(buf) {
		k.final = windows.UTF16ToString(buf[:n])
	}
	return k, nil
}

func (k *heldKey) close() {
	if k != nil && k.c != nil {
		k.c.close()
		k.c, k.h = nil, 0
	}
}

// Rights the build must not hold on its signer's key, from what an attacker with the build's token
// can do with each (review rounds 36 and 37):
//
//	on the key:   read data (reads it); write data and append data (truncate or overwrite it, so
//	              later signing runs have no key); DELETE (remove it, then create one it owns);
//	              WRITE_DAC and WRITE_OWNER (grant itself read, then read).
//	on the directory it is in: add file and delete child (replace the key with a file the build
//	              owns, whatever the key's own list says), WRITE_DAC and WRITE_OWNER.
//	on every directory above that: WRITE_DAC and WRITE_OWNER (a change to a directory's list
//	              propagates to the files below it that inherit).
//
// Taking ownership through SeTakeOwnershipPrivilege is a privilege, not an access list, and the
// build's token holds none (restrictedBuildToken drops every privilege), so it is not checked here.
const (
	accWriteData   = 0x00000002
	accAppendData  = 0x00000004
	accAddFile     = 0x00000002 // on a directory
	accDeleteChild = 0x00000040
	accDelete      = 0x00010000
	accWriteDAC    = 0x00040000
	accWriteOwner  = 0x00080000
)

type keyRight struct {
	bit  uint32
	name string
}

var (
	rightsOnKey = []keyRight{{accReadData, "read its data"}, {accWriteData, "overwrite it (write data)"}, {accAppendData, "extend it (append data)"},
		{accDelete, "delete it (DELETE)"}, {accWriteDAC, "change its access list (WRITE_DAC)"}, {accWriteOwner, "take its ownership (WRITE_OWNER)"}}
	rightsOnKeyDir = []keyRight{{accAddFile, "create files (replace the key)"}, {accDeleteChild, "delete files (FILE_DELETE_CHILD)"},
		{accWriteDAC, "change its access list (WRITE_DAC)"}, {accWriteOwner, "take its ownership (WRITE_OWNER)"}}
	rightsAboveKeyDir = []keyRight{{accWriteDAC, "change its access list (WRITE_DAC)"}, {accWriteOwner, "take its ownership (WRITE_OWNER)"}}
)

// exposure asks Windows, on each held object's own descriptor, whether tok holds any right in the
// lists above. It returns the first it finds ("" when none).
func (k *heldKey) exposure(tok windows.Token) (string, error) {
	check := func(h windows.Handle, what string, rights []keyRight) (string, error) {
		sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, infoForAccessCheck)
		if err != nil {
			return "", fmt.Errorf("GetSecurityInfo(%s): %w", what, err)
		}
		for _, r := range rights {
			ok, err := accessCheck(tok, sd, r.bit)
			if err != nil {
				return "", err
			}
			if ok {
				return fmt.Sprintf("%s %s", r.name, what), nil
			}
		}
		return "", nil
	}
	if got, err := check(k.h, "on the key", rightsOnKey); err != nil || got != "" {
		return got, err
	}
	if k.c != nil && len(k.c.hs) > 1 {
		dirs := k.c.hs[:len(k.c.hs)-1]
		for i := len(dirs) - 1; i >= 0; i-- {
			rights, what := rightsAboveKeyDir, fmt.Sprintf("on a directory above the key (level %d)", i)
			if i == len(dirs)-1 {
				rights, what = rightsOnKeyDir, "in the key's directory"
			}
			if got, err := check(dirs[i], what, rights); err != nil || got != "" {
				return got, err
			}
		}
	}
	return "", nil
}

func closeKeys(ks []*heldKey) {
	for _, k := range ks {
		k.close()
	}
}

// openKeys opens every protect file and holds it; any that cannot be opened refuses the run.
func openKeys(protect []string) ([]*heldKey, error) {
	var ks []*heldKey
	for _, p := range protect {
		if p == "" {
			continue
		}
		k, err := openHeldKey(p)
		if err != nil {
			closeKeys(ks)
			return nil, fmt.Errorf("%w: %v", ErrKeyReadable, err)
		}
		ks = append(ks, k)
	}
	return ks, nil
}

// keysUnreadable refuses (ErrKeyReadable) when tok may read any held key, as Windows evaluates
// the key's own access list for the token, so a key that merely inherits the checkout's read
// permission, one reached through a junction, and one the working directory's grant has just
// exposed are all caught. workdir only names the directory in the message.
func keysUnreadable(tok windows.Token, keys []*heldKey, workdir string) error {
	for _, k := range keys {
		exposed, err := k.exposure(tok)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrKeyReadable, err)
		}
		if exposed != "" {
			where := ""
			if PathInside(workdir, k.path) || (k.final != "" && PathInside(workdir, k.final)) {
				where = fmt.Sprintf(" (it is inside the working directory %s)", workdir)
			}
			return fmt.Errorf("%w: %s (%s)%s: the build's token may %s. Keep the key where only SYSTEM and Administrators may read it or change who can", ErrKeyReadable, k.path, orStr(k.final, "path not resolved"), where, exposed)
		}
	}
	return nil
}

// CheckKeysUnreadable opens the protect files, checks them, and closes them: the one-shot form.
func CheckKeysUnreadable(tok windows.Token, protect []string, workdir string) error {
	ks, err := openKeys(protect)
	if err != nil {
		return err
	}
	defer closeKeys(ks)
	return keysUnreadable(tok, ks, workdir)
}

func orStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
