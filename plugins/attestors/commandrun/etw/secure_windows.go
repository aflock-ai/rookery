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
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// A session's control rights come from a security descriptor keyed by the
// session's control GUID, and the default one lets LocalService (and other
// built-in accounts) stop any session; measured on Windows Server 2025 by lane
// W3, run 15: a medium-integrity LocalService probe stopped the session. So a
// session started with SecureControl gets its own control GUID and a DACL of
// SYSTEM, Administrators and Performance Log Users only, which the build
// token (Administrators and Performance Log Users deny-only, or LocalService)
// does not match. The descriptor is stored in the registry by
// EventAccessControl; it is deleted when the session stops, and a stale one of
// a dead pid is deleted by the next start (reapAbandoned).

const (
	eventSecuritySetDACL = 0
	eventSecurityAddDACL = 2
	wmiGuidAllAccess     = 0x1FFFFF
	aclAllow             = 1

	wmiSecurityKey = `SYSTEM\CurrentControlSet\Control\WMI\Security`
)

var procEventAccessControl = advapi32.NewProc("EventAccessControl")

var controlSeq atomic.Uint32

// controlGUID is this session's control GUID: Data1 is the pid, Data2 a
// sequence, and Data3 and Data4 a marker so a stale one is known as ours.
func controlGUID() windows.GUID {
	return windows.GUID{Data1: uint32(windows.GetCurrentProcessId()), Data2: uint16(controlSeq.Add(1)), Data3: 0x4e57,
		Data4: [8]byte{'c', 'i', 'l', 'o', 'c', 'k', '-', 'e'}}
}

func isControlGUID(g windows.GUID) bool {
	return g.Data3 == 0x4e57 && g.Data4 == [8]byte{'c', 'i', 'l', 'o', 'c', 'k', '-', 'e'}
}

// secureControl sets the DACL of guid to SYSTEM, Administrators and
// Performance Log Users, full control, and nothing else.
func secureControl(g windows.GUID) error {
	for i, s := range []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-32-559"} {
		sid, err := windows.StringToSid(s)
		if err != nil {
			return err
		}
		op := uintptr(eventSecurityAddDACL)
		if i == 0 {
			op = eventSecuritySetDACL
		}
		if r, _, _ := procEventAccessControl.Call(uintptr(unsafe.Pointer(&g)), op, uintptr(unsafe.Pointer(sid)), wmiGuidAllAccess, aclAllow); r != 0 {
			return fmt.Errorf("EventAccessControl %s: %w", s, windows.Errno(r))
		}
	}
	return nil
}

func guidName(g windows.GUID) string { return strings.ToLower(guidString(g)) }

// removeControlSecurity deletes the stored descriptor of guid (either spelling).
func removeControlSecurity(g windows.GUID) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, wmiSecurityKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer func() { _ = k.Close() }()
	n := guidName(g)
	_ = k.DeleteValue(n)
	_ = k.DeleteValue("{" + n + "}")
}

// reapStaleControlSecurity deletes the descriptors of control GUIDs of this
// kind whose pid is no longer running.
func reapStaleControlSecurity() {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, wmiSecurityKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer func() { _ = k.Close() }()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return
	}
	for _, name := range names {
		g, err := windows.GUIDFromString("{" + strings.Trim(name, "{}") + "}")
		if err != nil || !isControlGUID(g) || processRunning(g.Data1) {
			continue
		}
		_ = k.DeleteValue(name)
	}
}

// ControlProbe is what a token can do to a session, tried by impersonating it.
type ControlProbe struct {
	// Query and Update are the Windows errors of ControlTrace(QUERY) and of a
	// no-op ControlTrace(UPDATE) on the session by name: 0 is allowed, 5 denied.
	Query, Update uint32
}

// Denied is true only when both were refused with access denied. Anything
// else (allowed, or an unexpected error) is not proof the token cannot control
// the session, so a caller must not read it as one.
func (p ControlProbe) Denied() bool {
	return p.Query == uint32(windows.ERROR_ACCESS_DENIED) && p.Update == uint32(windows.ERROR_ACCESS_DENIED)
}

func (p ControlProbe) String() string {
	return fmt.Sprintf("query=%d update=%d", p.Query, p.Update)
}

// ProbeControl tries, as tok, to query and to update the session: the rights
// ControlTrace(STOP) and a provider disable need are checked the same way, and
// neither the probe's query nor its no-op update changes the session. The
// access check uses the thread's impersonation token, so the probe runs on a
// locked thread and reverts.
func (s *Session) ProbeControl(tok windows.Token) (ControlProbe, error) {
	var imp windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE|windows.TOKEN_DUPLICATE, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		return ControlProbe{}, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer func() { _ = imp.Close() }()

	try := func(code uintptr) (uint32, error) {
		buf, _, name, err := propsBuf(s.cfg.Name)
		if err != nil {
			return 0, err
		}
		r, _, _ := procControlTrace.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])), code)
		return errno(r), nil
	}
	// The probe runs as the build's token; a thread whose revert failed would keep it, and
	// onImpersonatingThread ends such a thread instead of handing it back (the caller is the signer).
	var p ControlProbe
	err := onImpersonatingThread(func() error {
		if err := windows.SetThreadToken(nil, imp); err != nil {
			return fmt.Errorf("SetThreadToken: %w", err)
		}
		return nil
	}, func() error {
		if err := windows.SetThreadToken(nil, 0); err != nil {
			return fmt.Errorf("SetThreadToken revert: %w", err)
		}
		return nil
	}, func() error {
		var err error
		if p.Query, err = try(0); err != nil {
			return err
		}
		p.Update, err = try(controlUpdate)
		return err
	})
	return p, err
}

const controlUpdate = 2

// SecureBuildToken makes the token the build runs with (BuildToken: for a SYSTEM
// caller, LocalService with its user SID deny-only) and probes, as that token,
// whether it can control this session; the result is recorded and the gap
// etw-tracee-can-control-session follows it, never the token's shape. The token
// is the same whatever the probe says: the secured session's DACL is defence in
// depth, and the build is never given a token the default session security would
// let stop an unrelated session.
func SecureBuildToken(s *Session) (windows.Token, string, ControlProbe, error) {
	tok, kind, err := BuildToken()
	if err != nil {
		return 0, "", ControlProbe{}, err
	}
	probe, perr := s.ProbeControl(tok)
	if perr != nil {
		_ = tok.Close()
		return 0, "", ControlProbe{}, perr
	}
	return tok, kind, probe, nil
}
