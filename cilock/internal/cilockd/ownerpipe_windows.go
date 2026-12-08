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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// pipeDialAccess is what the owner's DACL grants and the dialer asks for:
// FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE.
const pipeDialAccess = pipeOwnerMask

// pipeFirstReadWait bounds how long a connected client may stay silent before
// it is closed: the token can be read only after the first read.
const pipeFirstReadWait = 5 * time.Second

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// ProcessSID is the SID of the token this process runs as: inside the
// service, NT SERVICE\cilockd.
func ProcessSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// DialOwnerPipe connects to the owner pipe with exactly the rights the DACL
// grants and at identification level, the lowest at which the server can read
// the caller's SID. The default (anonymous) level would show the server
// S-1-5-7.
func DialOwnerPipe(ctx context.Context, name string) (net.Conn, error) {
	return winio.DialPipeAccessImpLevel(ctx, name, pipeDialAccess, winio.PipeImpLevelIdentification)
}

// ListenOwnerPipe serves the owner pipe as the cilockd service account for
// the one user SID owner. It refuses to run under any other account, creates
// the pipe as its first instance (an existing name fails), reads the DACL
// back from the live pipe and closes it unless it is exactly the two ACEs.
// The returned listener already closes every client that is not owner.
func ListenOwnerPipe(owner string, id *Identity, log io.Writer) (net.Listener, error) {
	service, err := ProcessSID()
	if err != nil {
		return nil, fmt.Errorf("owner pipe: reading this process's SID: %w", err)
	}
	if want, err := ServiceSIDFor(DaemonServiceName); err != nil || want != service {
		return nil, fmt.Errorf("owner pipe: this process runs as %s, not %s (%v); cilockd serves the pipe only as its own service account", service, DaemonAccount, err)
	}
	sddl, err := OwnerPipeSDDL(service, owner)
	if err != nil {
		return nil, fmt.Errorf("owner pipe: %w (cilockd serves the pipe only as its own service account)", err)
	}
	raw, err := listenPipeSDDL(OwnerPipeName, sddl)
	if err != nil {
		return nil, err
	}
	// go-winio makes a connectable instance only while an Accept is pending
	// (the first instance is created disconnected), so the accept loop starts
	// before the read-back, which opens the pipe by name.
	ln := OwnerPipeListener(raw, id, owner, log)
	if err := verifyLivePipe(OwnerPipeName, service, owner); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func listenPipeSDDL(name, sddl string) (net.Listener, error) {
	ln, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: sddl, InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
	if err != nil {
		return nil, fmt.Errorf("owner pipe: creating %s as its first instance: %w (another process may already hold the name)", name, err)
	}
	return ln, nil
}

// verifyLivePipe reads the DACL of the pipe name and compares it with the
// descriptor asked for. The read opens one connection, which the listener's
// accept loop drops when the client has gone.
func verifyLivePipe(name, service, owner string) error {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	// ERROR_PIPE_BUSY means no instance is connectable yet: the listener's
	// accept goroutine has not made one. Retry for a bounded time.
	// The DACL is read from an open handle, never by name: GetNamedSecurityInfo
	// fails with ERROR_INVALID_PARAMETER on a pipe whose DACL is not protected,
	// so the refusal would name a read error instead of the missing protection
	// (#25429). The open allows identification only, so whatever holds the name
	// cannot act as this process.
	var h windows.Handle
	for deadline := time.Now().Add(3 * time.Second); ; {
		h, err = windows.CreateFile(p, windows.READ_CONTROL, 0, nil, windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("owner pipe: opening %s to read its DACL: %w", name, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("owner pipe: reading the DACL of %s: %w", name, err)
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("owner pipe: %s has no DACL: %w", name, err)
	}
	if acl == nil {
		return fmt.Errorf("owner pipe: %s has a null DACL, which grants everyone access", name)
	}
	aces := make([]pipeACE, 0, acl.AceCount)
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		aces = append(aces, pipeACE{Type: ace.Header.AceType, Flags: ace.Header.AceFlags, Mask: uint32(ace.Mask),
			SID: (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()})
	}
	if err := CheckOwnerPipeDACL(ctl&windows.SE_DACL_PROTECTED != 0, aces, service, owner); err != nil {
		return fmt.Errorf("owner pipe: %w", err)
	}
	return nil
}

// pipeClientSID reads the SID of the client of an accepted pipe connection by
// impersonating it at the level the client allowed, and reverting at once.
// Windows impersonates a pipe client only after the server has read from it.
// The goroutine stays locked to its thread when the revert fails, so the
// thread ends with it and never serves another request as the client.
func pipeClientSID(c net.Conn) (string, error) {
	fdc, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return "", fmt.Errorf("%T has no handle", c)
	}
	runtime.LockOSThread()
	if r, _, err := procImpersonateNamedPipeClient.Call(fdc.Fd()); r == 0 {
		runtime.UnlockOSThread()
		return "", fmt.Errorf("ImpersonateNamedPipeClient: %w", err)
	}
	sid, serr := threadTokenSID()
	if err := windows.RevertToSelf(); err != nil {
		return "", errors.Join(serr, fmt.Errorf("RevertToSelf: %w", err))
	}
	runtime.UnlockOSThread()
	return sid, serr
}

func threadTokenSID() (string, error) {
	th, err := windows.GetCurrentThread()
	if err != nil {
		return "", err
	}
	var tok windows.Token
	if err := windows.OpenThreadToken(th, windows.TOKEN_QUERY, true, &tok); err != nil {
		return "", fmt.Errorf("OpenThreadToken: %w", err)
	}
	defer func() { _ = tok.Close() }()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// peekedConn replays the byte read to wake the token before the HTTP server
// sees the connection.
type peekedConn struct {
	net.Conn
	head []byte
}

func (c *peekedConn) Read(b []byte) (int, error) {
	if len(c.head) > 0 {
		n := copy(b, c.head)
		c.head = c.head[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// NewOwnerPipeIdentity is the boot self-test of the pipe's identity lookup:
// it dials a private pipe as this process and requires the server side to
// read this process's own SID, the positive control of cilockd.md §3.2.
func NewOwnerPipeIdentity(stateDir string, log io.Writer) *Identity {
	return &Identity{run: pipeSelfTest, statePath: filepath.Join(stateDir, "state.json"), log: log}
}

func pipeSelfTest(ctx context.Context) error {
	self, err := ProcessSID()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, pipeFirstReadWait)
	defer cancel()
	name := fmt.Sprintf(`\\.\pipe\cilockd-selftest-%d-%d`, windows.GetCurrentProcessId(), time.Now().UnixNano())
	ln, err := listenPipeSDDL(name, "D:P(A;;GA;;;"+self+")")
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	got := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- err
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetReadDeadline(time.Now().Add(pipeFirstReadWait))
		var b [1]byte
		if _, err := c.Read(b[:]); err != nil {
			got <- err
			return
		}
		sid, err := pipeClientSID(c)
		if err == nil && sid != self {
			err = fmt.Errorf("the pipe client read as %s, this process is %s", sid, self)
		}
		got <- err
	}()
	cl, err := winio.DialPipeAccessImpLevel(ctx, name, windows.GENERIC_READ|windows.GENERIC_WRITE, winio.PipeImpLevelIdentification)
	if err != nil {
		return err
	}
	defer func() { _ = cl.Close() }()
	if _, err := cl.Write([]byte{0}); err != nil {
		return err
	}
	select {
	case err := <-got:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// OwnerPipeListener closes every connection whose client token is not owner
// before a byte of HTTP is read (ACC-1, ACC-3), and hands the rest on with
// their caller. A client that stays silent is closed after pipeFirstReadWait.
func OwnerPipeListener(ln net.Listener, id *Identity, owner string, log io.Writer) net.Listener {
	l := &ownerPipeListener{ln: ln, id: id, owner: owner, log: log,
		conns: make(chan net.Conn), dead: make(chan struct{}), done: make(chan struct{})}
	go l.loop()
	return l
}

type ownerPipeListener struct {
	ln    net.Listener
	id    *Identity
	owner string
	log   io.Writer
	seq   atomic.Uint64
	conns chan net.Conn
	err   error         // set before dead is closed
	dead  chan struct{} // closed when the underlying listener's Accept failed
	done  chan struct{}
	once  sync.Once
}

func (l *ownerPipeListener) loop() {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			// The terminal error is kept for every current and future Accept.
			l.err = err
			close(l.dead)
			return
		}
		go l.admit(c)
	}
}

func (l *ownerPipeListener) admit(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(pipeFirstReadWait))
	var b [1]byte
	n, err := c.Read(b[:])
	if err != nil || n != 1 {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	var sid string
	passed := l.id.Passed()
	if passed {
		sid, err = pipeClientSID(c)
	}
	caller, reason := admitPipeClient(passed, sid, err, l.owner, l.seq.Add(1))
	if reason != "" {
		if l.log != nil {
			_, _ = fmt.Fprintf(l.log, "cilockd: closed at accept: %s (%s)\n", reason, sid)
		}
		_ = c.Close()
		return
	}
	select {
	case l.conns <- &identifiedConn{Conn: &peekedConn{Conn: c, head: b[:n]}, caller: caller}:
	case <-l.done:
		_ = c.Close()
	}
}

func (l *ownerPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.dead:
		return nil, l.err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *ownerPipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.ln.Close()
}

func (l *ownerPipeListener) Addr() net.Addr { return l.ln.Addr() }
