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

const infoForAccessCheck = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION

// allows says whether tok may have the access in want to the held directory.
func (d *heldDir) allows(tok windows.Token, want uint32) (bool, error) {
	sd, err := d.sd(infoForAccessCheck)
	if err != nil {
		return false, err
	}
	return accessCheck(tok, sd, want)
}

// canUse is nil when tok may read, execute and write the held directory, and otherwise
// names what it may not.
func (d *heldDir) canUse(tok windows.Token) error {
	var missing []string
	for _, c := range []struct {
		name string
		want uint32
	}{{"read", accRead}, {"execute", accExecute}, {"write", accWrite}} {
		ok, err := d.allows(tok, c.want)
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
