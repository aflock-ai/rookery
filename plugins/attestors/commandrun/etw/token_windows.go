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
	"unsafe"

	"golang.org/x/sys/windows"
)

// The token the traced build runs with. SLSA v1.2 requires signing secrets to be
// inaccessible to the build, and a build with the tracer's own token can stop
// the ETW session and open the collector for write. So the build gets a
// restricted, medium-integrity, non-administrator token (precedent: W1's
// install.ps1 version probe, proven on Windows Server 2025):
//
//   - a SYSTEM caller: NT AUTHORITY\LocalService (a service logon; SYSTEM holds
//     SeTcbPrivilege), all privileges but SeChangeNotify removed, and its own user
//     SID deny-only, and its logon SID the one identity a file grant can name (see
//     grant_windows.go). The default ETW session security grants control by the
//     LocalService SID, not by privilege: a plain LocalService token can stop any
//     default-security session on the host (measured, run 15), so the build never
//     gets it. With the user SID deny-only the same stop is refused (run 16,
//     secureSession=false denyUser=true: stop=5 vmwrite=5);
//   - any other caller: this process's token, LUA-filtered (Administrators
//     deny-only, no privileges), plus Performance Log Users deny-only, since
//     that group may control sessions too;
//   - either: lowered to medium integrity, which cannot open a High or System
//     process for write.
//
// Restricting SIDs and WRITE_RESTRICTED are not used: on the same host they
// kill DLL initialisation (0xC0000142). Named limit: the token keeps the
// caller's own user SID (or is LocalService), so the build reads what that
// identity reads.
const (
	TokenKindRestricted             = "restricted-medium"
	TokenKindRestrictedLocalService = "restricted-medium-localservice"
	// TokenKindBuildSystemCaller is what a SYSTEM caller's build runs with:
	// LocalService, medium integrity, no privileges, its user SID deny-only.
	TokenKindBuildSystemCaller = "restricted-medium-localservice+user-deny-only"
)

var (
	// advapi32 is shared by every file of the package that calls into it.
	advapi32                  = windows.NewLazySystemDLL("advapi32.dll")
	procCreateRestrictedToken = advapi32.NewProc("CreateRestrictedToken")
	procLogonUser             = advapi32.NewProc("LogonUserW")
)

const (
	disableMaxPrivilege = 0x1
	luaToken            = 0x4
	logon32Service      = 5
)

// CallerIsSystem says whether this process runs as NT AUTHORITY\\SYSTEM, the only
// caller whose build runs under a different identity (LocalService).
func CallerIsSystem() (bool, error) {
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &self); err != nil {
		return false, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer func() { _ = self.Close() }()
	user, err := self.GetTokenUser()
	if err != nil {
		return false, fmt.Errorf("GetTokenUser: %w", err)
	}
	return user.User.Sid.IsWellKnown(windows.WinLocalSystemSid), nil
}

// restrictedBuildToken makes the primary token the build is started with and
// says which kind it is. denyUser (SYSTEM callers only: it is LocalService's
// own user SID) also makes the token's user SID deny-only, so an ACE that names
// the account does not match it. The caller closes the token.
func restrictedBuildToken(denyUser bool) (windows.Token, string, error) {
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT, &self); err != nil {
		return 0, "", fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer func() { _ = self.Close() }()
	user, err := self.GetTokenUser()
	if err != nil {
		return 0, "", fmt.Errorf("GetTokenUser: %w", err)
	}
	system := user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)

	src, kind := self, TokenKindRestricted
	if system {
		var ls windows.Token
		domain, _ := windows.UTF16PtrFromString("NT AUTHORITY")
		name, _ := windows.UTF16PtrFromString("LocalService")
		r, _, e := procLogonUser.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(domain)), 0, logon32Service, 0, uintptr(unsafe.Pointer(&ls)))
		if r == 0 {
			return 0, "", fmt.Errorf("LogonUser LocalService: %w", e)
		}
		defer func() { _ = ls.Close() }()
		src, kind = ls, TokenKindRestrictedLocalService
	}

	// Deny-only groups: every one of the two the token holds, enabled or not.
	groups, err := src.GetTokenGroups()
	if err != nil {
		return 0, "", fmt.Errorf("GetTokenGroups: %w", err)
	}
	held := groups.AllGroups()
	var deny []windows.SIDAndAttributes
	for _, s := range []string{"S-1-5-32-544", "S-1-5-32-559"} { // Administrators, Performance Log Users
		sid, err := windows.StringToSid(s)
		if err != nil {
			return 0, "", err
		}
		for _, g := range held {
			// Present at all, enabled or not: a holder of TOKEN_ADJUST_GROUPS can enable a
			// disabled group, but never a deny-only one.
			if g.Sid.Equals(sid) && g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
				deny = append(deny, windows.SIDAndAttributes{Sid: sid})
				break
			}
		}
	}
	flags := uint32(disableMaxPrivilege)
	if !system {
		flags |= luaToken
	}
	if denyUser && system {
		kind = TokenKindBuildSystemCaller
		lu, err := src.GetTokenUser()
		if err != nil {
			return 0, "", fmt.Errorf("GetTokenUser(LocalService): %w", err)
		}
		deny = append(deny, windows.SIDAndAttributes{Sid: lu.User.Sid})
	}
	var denyPtr *windows.SIDAndAttributes
	if len(deny) > 0 {
		denyPtr = &deny[0]
	}
	var tok windows.Token
	r, _, e := procCreateRestrictedToken.Call(uintptr(src), uintptr(flags), uintptr(len(deny)), uintptr(unsafe.Pointer(denyPtr)),
		0, 0, 0, 0, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return 0, "", fmt.Errorf("CreateRestrictedToken: %w", e)
	}
	if denyUser && system {
		// With the user SID deny-only the default DACL (which names it) would lock the
		// build out of its own objects; the logon SID is the build's identity for access.
		if err := setBuildDefaultDACL(tok); err != nil {
			_ = tok.Close()
			return 0, "", fmt.Errorf("the build token's default DACL: %w", err)
		}
	}
	medium, err := windows.StringToSid("S-1-16-8192")
	if err != nil {
		_ = tok.Close()
		return 0, "", err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(tok, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		_ = tok.Close()
		return 0, "", fmt.Errorf("SetTokenInformation(integrity): %w", err)
	}
	return tok, kind, nil
}

// AsBuildIdentity runs fn on a locked OS thread that impersonates
// NT AUTHORITY\LocalService, the identity a SYSTEM caller's build runs as. The
// build's image is looked up and opened by CreateProcessAsUser under the
// caller's own security context, so without this a path on a share would be
// opened and authenticated as SYSTEM (the machine account) before any build code
// runs. The impersonation token holds the two privileges CreateProcessAsUser
// needs to assign the build's primary token (LocalService is granted both,
// disabled by default). A failure to impersonate is an error: the build is never
// launched as the caller instead.
func AsBuildIdentity(fn func() error) error {
	var ls windows.Token
	domain, _ := windows.UTF16PtrFromString("NT AUTHORITY")
	name, _ := windows.UTF16PtrFromString("LocalService")
	r, _, e := procLogonUser.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(domain)), 0, logon32Service, 0, uintptr(unsafe.Pointer(&ls)))
	if r == 0 {
		return fmt.Errorf("LogonUser LocalService: %w", e)
	}
	defer func() { _ = ls.Close() }()
	var imp windows.Token
	if err := windows.DuplicateTokenEx(ls, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		return fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer func() { _ = imp.Close() }()
	for _, priv := range []string{"SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"} {
		var luid windows.LUID
		p, _ := windows.UTF16PtrFromString(priv)
		if err := windows.LookupPrivilegeValue(nil, p, &luid); err != nil {
			return fmt.Errorf("LookupPrivilegeValue %s: %w", priv, err)
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}}}
		if err := windows.AdjustTokenPrivileges(imp, false, &tp, 0, nil, nil); err != nil {
			return fmt.Errorf("AdjustTokenPrivileges %s: %w", priv, err)
		}
	}
	// A thread whose RevertToSelf failed would carry LocalService's token on; onImpersonatingThread ends it.
	return onImpersonatingThread(func() error {
		if err := windows.SetThreadToken(nil, imp); err != nil {
			return fmt.Errorf("SetThreadToken: %w", err)
		}
		return nil
	}, func() error {
		if err := windows.RevertToSelf(); err != nil {
			return fmt.Errorf("RevertToSelf: %w", err)
		}
		return nil
	}, fn)
}

// CanStartSessions says whether this process may start an ETW session: it is, with
// the group enabled in its token (an elevated administrator, SYSTEM), a member of
// Administrators or Performance Log Users. A refusal made on this before anything is
// signed beats the session start failing inside an attestor, which leaves a signed
// collection of the others.
func CanStartSessions() bool {
	for _, s := range []string{"S-1-5-32-544", "S-1-5-32-559"} {
		sid, err := windows.StringToSid(s)
		if err != nil {
			continue
		}
		if ok, err := windows.Token(0).IsMember(sid); err == nil && ok {
			return true
		}
	}
	return false
}

// BuildToken is the token the build runs with, for either kind of caller: a
// SYSTEM caller's LocalService with its user SID deny-only (never the plain
// LocalService token, which the default session security lets stop any session),
// and any other caller's LUA-filtered token. The caller closes it.
func BuildToken() (windows.Token, string, error) {
	system, err := CallerIsSystem()
	if err != nil {
		return 0, "", err
	}
	return restrictedBuildToken(system)
}

// ProcessIntegrityRID reads the integrity level of a process's token from the
// outside (a build under a deny-only user SID cannot open its own token, so it
// cannot report it). The tracer requires Medium (0x2000) before a build runs.
func ProcessIntegrityRID(pid uint32) (uint32, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, fmt.Errorf("OpenProcess: %w", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return 0, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer func() { _ = tok.Close() }()
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, nil, 0, &n)
	if n == 0 {
		return 0, errors.New("TokenIntegrityLevel: no size")
	}
	b := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, &b[0], n, &n); err != nil {
		return 0, fmt.Errorf("GetTokenInformation(integrity): %w", err)
	}
	l := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0]))
	return l.Label.Sid.SubAuthority(uint32(l.Label.Sid.SubAuthorityCount()) - 1), nil
}

// MediumIntegrity is the level the build's token is set to.
const MediumIntegrity = 0x2000

// CheckSuspendedRoot is the check made on the build's root while it is still
// suspended; an error is a refusal and the caller ends the root before it runs a
// thing. Without the job nothing the build leaves running can be found or ended
// (an enclosing job that forbids nesting lands here), so a helper could change
// outputs after the step is signed. With a restricted token (restricted), the root
// must be medium integrity, read from outside because a build under a deny-only
// user SID cannot open its own token.
func CheckSuspendedRoot(pid uint32, jobOK, restricted bool) error {
	if !jobOK {
		return errors.New("the command could not be put in a job object (an enclosing job may forbid nesting), " +
			"so what it leaves running could not be found or ended")
	}
	if restricted {
		if il, err := ProcessIntegrityRID(pid); err != nil || il != MediumIntegrity {
			return fmt.Errorf("the build's token is not medium integrity (level %#x, %v)", il, err)
		}
	}
	return nil
}

// BuildLogonSID is the logon SID of the build's token, the S-1-5-5-X-Y group
// with SE_GROUP_LOGON_ID that is enabled in it.
func BuildLogonSID(tok windows.Token) (*windows.SID, error) {
	groups, err := tok.GetTokenGroups()
	if err != nil {
		return nil, fmt.Errorf("GetTokenGroups: %w", err)
	}
	for _, g := range groups.AllGroups() {
		if g.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID && g.Attributes&windows.SE_GROUP_ENABLED != 0 {
			return g.Sid.Copy()
		}
	}
	return nil, errors.New("the build's token has no enabled logon SID")
}

func sidTrustee(sid *windows.SID) windows.TRUSTEE {
	return windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_UNKNOWN, TrusteeValue: windows.TrusteeValueFromSID(sid)}
}

// setBuildDefaultDACL gives the build's token a default DACL of SYSTEM and its
// own logon SID. The default one names the user SID, which is deny-only, so
// without this the build could not open the process, token or object it created.
func setBuildDefaultDACL(tok windows.Token) error {
	logon, err := BuildLogonSID(tok)
	if err != nil {
		return err
	}
	system, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		return err
	}
	var entries []windows.EXPLICIT_ACCESS
	for _, s := range []*windows.SID{system, logon} {
		entries = append(entries, windows.EXPLICIT_ACCESS{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.SET_ACCESS, Trustee: sidTrustee(s)})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	info := struct{ DefaultDacl *windows.ACL }{acl}
	return windows.SetTokenInformation(tok, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
}
