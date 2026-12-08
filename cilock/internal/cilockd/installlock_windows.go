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

//go:build windows

package cilockd

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The install lock lives in a private namespace whose boundary is the
// Administrators group (CreateBoundaryDescriptor, CreatePrivateNamespace): a
// process whose token does not hold that SID cannot create the namespace or
// open anything in it, so a standard user cannot reserve the lock's name and
// block every install and uninstall. A name in the global namespace has no
// such protection: whoever creates it first owns it.

var (
	k32                            = windows.NewLazySystemDLL("kernel32.dll")
	procCreateBoundaryDescriptor   = k32.NewProc("CreateBoundaryDescriptorW")
	procAddSIDToBoundaryDescriptor = k32.NewProc("AddSIDToBoundaryDescriptor")
	procDeleteBoundaryDescriptor   = k32.NewProc("DeleteBoundaryDescriptor")
	procCreatePrivateNamespace     = k32.NewProc("CreatePrivateNamespaceW")
	procOpenPrivateNamespace       = k32.NewProc("OpenPrivateNamespaceW")
	procClosePrivateNamespace      = k32.NewProc("ClosePrivateNamespace")
)

const (
	installNamespaceAlias = "cilockd-install"
	installBoundaryName   = "cilockd-install-boundary"
)

// openInstallNamespace creates (or opens) the private namespace bounded by the
// Administrators SID. The boundary descriptor is freed before it returns.
func openInstallNamespace() (uintptr, error) {
	bdName, err := windows.UTF16PtrFromString(installBoundaryName)
	if err != nil {
		return 0, err
	}
	bd, _, e := procCreateBoundaryDescriptor.Call(uintptr(unsafe.Pointer(bdName)), 0)
	if bd == 0 {
		return 0, fmt.Errorf("creating the lock's boundary: %w", e)
	}
	defer func() { _, _, _ = procDeleteBoundaryDescriptor.Call(bd) }()
	admins, err := windows.StringToSid(sidAdministrators)
	if err != nil {
		return 0, err
	}
	if r, _, e := procAddSIDToBoundaryDescriptor.Call(uintptr(unsafe.Pointer(&bd)), uintptr(unsafe.Pointer(admins))); r == 0 {
		return 0, fmt.Errorf("adding Administrators to the lock's boundary: %w", e)
	}
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;BA)(A;;GA;;;SY)")
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	alias, err := windows.UTF16PtrFromString(installNamespaceAlias)
	if err != nil {
		return 0, err
	}
	ns, _, e := procCreatePrivateNamespace.Call(uintptr(unsafe.Pointer(&sa)), bd, uintptr(unsafe.Pointer(alias)))
	if ns == 0 && errors.Is(e, windows.ERROR_ALREADY_EXISTS) {
		ns, _, e = procOpenPrivateNamespace.Call(bd, uintptr(unsafe.Pointer(alias)))
	}
	if ns == 0 {
		return 0, fmt.Errorf("the install lock's namespace is not open to this process (it needs an elevated Administrators token): %w", e)
	}
	return ns, nil
}

// lockInstall takes the lock an install or uninstall holds from its preflight
// to its last step, so two runs cannot interleave their checks and their
// changes. A run that cannot take it stops. A mutex belongs to the thread that
// took it, so the calling goroutine stays on that thread until the release; a
// process that dies holding it frees it.
func lockInstall() (func(), error) {
	runtime.LockOSThread()
	ns, err := openInstallNamespace()
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(installNamespaceAlias + `\lock`)
	if err != nil {
		_, _, _ = procClosePrivateNamespace.Call(ns, 0)
		runtime.UnlockOSThread()
		return nil, err
	}
	m, err := windows.CreateMutex(nil, false, name)
	if m == 0 {
		_, _, _ = procClosePrivateNamespace.Call(ns, 0)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("taking the install lock: %w", err)
	}
	ev, werr := windows.WaitForSingleObject(m, 0)
	if werr != nil || (ev != windows.WAIT_OBJECT_0 && ev != uint32(windows.WAIT_ABANDONED)) {
		_ = windows.CloseHandle(m)
		_, _, _ = procClosePrivateNamespace.Call(ns, 0)
		runtime.UnlockOSThread()
		return nil, errors.New("another cilockd install or uninstall is running; wait for it to finish")
	}
	return func() {
		_ = windows.ReleaseMutex(m)
		_ = windows.CloseHandle(m)
		_, _, _ = procClosePrivateNamespace.Call(ns, 0)
		runtime.UnlockOSThread()
	}, nil
}
