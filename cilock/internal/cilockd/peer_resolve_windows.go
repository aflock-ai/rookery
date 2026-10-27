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

package cilockd

// The Windows observations behind a caller lookup (docs/design/cilockd/
// windows.md §4.1, W05). This file reads tables, pins a process and reads its
// token; resolveWindowsPeer (peer_windows_logic.go) decides. The Resolver
// runs where SeDebugPrivilege is held: the cilockd-peer service (W06), or the
// daemon under fallback A (W07). The daemon's own lookup never holds it.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// processSynchronize is SYNCHRONIZE: wait on the handle to see an exit.
const processSynchronize = 0x00100000

// Resolver names the account behind a loopback TCP connection.
type Resolver struct{ selfPID uint32 }

// NewResolver enables SeDebugPrivilege on this process's token and reads it
// back; without it OpenProcessToken fails for every other account's process,
// so a Resolver that could not enable it refuses to exist.
func NewResolver() (*Resolver, error) {
	if err := enablePrivilege("SeDebugPrivilege"); err != nil {
		return nil, fmt.Errorf("cilockd peer resolver: %w", err)
	}
	return &Resolver{selfPID: windows.GetCurrentProcessId()}, nil
}

// Lookup names the caller of an accepted connection this process serves.
func (r *Resolver) Lookup(c *net.TCPConn) (Caller, error) {
	caller, _, err := r.resolveConn(c)
	return caller, err
}

func (r *Resolver) resolveConn(c *net.TCPConn) (Caller, bool, error) {
	l, lok := c.LocalAddr().(*net.TCPAddr)
	rm, rok := c.RemoteAddr().(*net.TCPAddr)
	if !lok || !rok || l == nil || rm == nil {
		return Caller{}, false, peerErr(reasonNotLoopback, "connection has no TCP addresses")
	}
	return r.ResolveTuple(l.AddrPort(), rm.AddrPort(), r.selfPID)
}

// LookupTuple is ResolveTuple without the elevation bit.
func (r *Resolver) LookupTuple(local, remote netip.AddrPort, serverPID uint32) (Caller, error) {
	caller, _, err := r.ResolveTuple(local, remote, serverPID)
	return caller, err
}

// ResolveTuple names the process at remote on the connection whose local
// end serverPID owns, and reports whether its token is elevated (decision 3:
// an elevated administrator is served and recorded as elevated, never
// refused for it). The resolver service passes the daemon's pid as reported
// by the service manager (W06); Lookup passes its own. elevated is false
// whenever err is not nil.
func (r *Resolver) ResolveTuple(local, remote netip.AddrPort, serverPID uint32) (caller Caller, elevated bool, err error) {
	in := winLookupInput{
		local:   netip.AddrPortFrom(local.Addr().Unmap(), local.Port()),
		remote:  netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port()),
		selfPID: serverPID,
	}
	if in.before, err = readTable(true); err != nil {
		return Caller{}, false, peerErr(reasonLookupError, "owner-module table: %v", err)
	}
	if in.pidRows, err = readTable(false); err != nil {
		return Caller{}, false, peerErr(reasonLookupError, "owner-pid table: %v", err)
	}
	// Pin the one candidate pid, if there is one; resolveWindowsPeer refuses
	// zero or many rows before it reads any fact.
	if m := rowsFor(in.before, in.remote, in.local); len(m) == 1 && m[0].pid != 0 {
		var release func()
		in.proc, release = readProcFacts(m[0].pid)
		defer release()
	}
	if in.after, err = readTable(true); err != nil {
		return Caller{}, false, peerErr(reasonLookupError, "owner-module table, second read: %v", err)
	}
	if caller, err = resolveWindowsPeer(in); err != nil {
		return Caller{}, false, err
	}
	// resolveWindowsPeer served only if in.proc is the facts of the one
	// peer row's pid, so the elevation read with them is that caller's.
	return caller, in.proc.Elevated, nil
}

// readProcFacts opens pid and reads what §4.1 steps 5 to 8 need. The handle
// stays open until release, which the caller runs after the second table
// read, so the pid cannot be reused in between.
func readProcFacts(pid uint32) (procFacts, func()) {
	f := procFacts{PID: pid}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|processSynchronize, false, pid)
	if err != nil {
		f.OpenErr = err
		return f, func() {}
	}
	release := func() { _ = windows.CloseHandle(h) }
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		f.TimesErr = err
		return f, release
	}
	f.Created = int64(created.HighDateTime)<<32 | int64(created.LowDateTime)
	ev, err := windows.WaitForSingleObject(h, 0)
	if err != nil {
		f.TimesErr = err
		return f, release
	}
	f.Exited = ev == windows.WAIT_OBJECT_0
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		f.TokenErr = err
		return f, release
	}
	defer func() { _ = tok.Close() }()
	f.SID, f.Username, f.TokenErr = tokenUser(tok)
	if f.TokenErr == nil {
		f.TokenErr = requirePrimary(tok)
	}
	// Elevation is reported, so an unreadable one refuses rather than
	// reading as "not elevated" (tok.IsElevated hides the error).
	if elevated, err := tokenElevated(tok); err != nil && f.TokenErr == nil {
		f.TokenErr = err
	} else {
		f.Elevated = elevated
	}
	f.Integrity = tokenIntegrity(tok)
	return f, release
}

// tokenUser is the token's user SID in string form and, for display only,
// DOMAIN\name when the SID resolves.
func tokenUser(tok windows.Token) (sid, username string, err error) {
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", "", err
	}
	sid = tu.User.Sid.String()
	if acct, dom, _, lerr := tu.User.Sid.LookupAccount(""); lerr == nil {
		username = dom + `\` + acct
	}
	return sid, username, nil
}

func requirePrimary(tok windows.Token) error {
	var typ, n uint32
	// TOKEN_TYPE is a DWORD enum; typ is a DWORD the call fills.
	if err := windows.GetTokenInformation(tok, windows.TokenType, (*byte)(unsafe.Pointer(&typ)), uint32(unsafe.Sizeof(typ)), &n); err != nil { //nolint:gosec // see above
		return err
	}
	if typ != windows.TokenPrimary {
		return fmt.Errorf("token type %d is not primary", typ)
	}
	return nil
}

func tokenElevated(tok windows.Token) (bool, error) {
	var e, n uint32
	// TOKEN_ELEVATION is one DWORD; e is a DWORD the call fills.
	if err := windows.GetTokenInformation(tok, windows.TokenElevation, (*byte)(unsafe.Pointer(&e)), uint32(unsafe.Sizeof(e)), &n); err != nil { //nolint:gosec // see above
		return false, err
	}
	return e != 0, nil
}

// tokenIntegrity is the integrity level SID (S-1-16-...), recorded only.
func tokenIntegrity(tok windows.Token) string {
	b, err := tokenInfo(tok, windows.TokenIntegrityLevel)
	if err != nil {
		return ""
	}
	// b is the TOKEN_MANDATORY_LABEL GetTokenInformation wrote, sized by it.
	return (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0])).Label.Sid.String() //nolint:gosec // see above
}

func tokenInfo(tok windows.Token, class uint32) ([]byte, error) {
	n := uint32(64)
	for i := 0; i < 4; i++ {
		b := make([]byte, n)
		err := windows.GetTokenInformation(tok, class, &b[0], n, &n)
		if err == nil {
			return b, nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("token information class %d kept growing", class)
}

// enablePrivilege enables name on this process's token and confirms it by
// reading the token back: AdjustTokenPrivileges reports success even when the
// token does not hold the privilege (ERROR_NOT_ALL_ASSIGNED).
func enablePrivilege(name string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer func() { _ = tok.Close() }()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		return err
	}
	b, err := tokenInfo(tok, windows.TokenPrivileges)
	if err != nil {
		return err
	}
	// b is the TOKEN_PRIVILEGES GetTokenInformation wrote, sized by it.
	for _, p := range (*windows.Tokenprivileges)(unsafe.Pointer(&b[0])).AllPrivileges() { //nolint:gosec // see above
		if p.Luid == luid && p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0 {
			return nil
		}
	}
	return fmt.Errorf("%s is not held by this process's token", name)
}

// SelfTest is §4.6: resolve the accepted end of a private loopback pair and
// require this process's own SID and pid; then ask about a tuple that does
// not exist and require a refusal.
func (r *Resolver) SelfTest(ctx context.Context) error {
	self, err := currentSID()
	if err != nil {
		return err
	}
	return selfTest(ctx, func(client, srv *net.TCPConn) error {
		c, err := r.Lookup(srv)
		if err != nil {
			return err
		}
		pid, _, _ := strings.Cut(c.Cookie, "@")
		if c.UID != self || pid != strconv.FormatUint(uint64(r.selfPID), 10) {
			return fmt.Errorf("self-test named %s (%s), want %s pid %d", c.UID, c.Cookie, self, r.selfPID)
		}
		la, ok := srv.LocalAddr().(*net.TCPAddr)
		if !ok {
			return fmt.Errorf("self-test listener address %v is not TCP", srv.LocalAddr())
		}
		l := la.AddrPort()
		ghost := netip.AddrPortFrom(l.Addr(), l.Port())
		if c, err := r.LookupTuple(l, ghost, r.selfPID); err == nil {
			return fmt.Errorf("self-test negative control named %s for a tuple that does not exist", c.UID)
		}
		return nil
	})
}

func currentSID() (string, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer func() { _ = tok.Close() }()
	sid, _, err := tokenUser(tok)
	return sid, err
}
