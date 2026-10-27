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

// jade:ring local

package cilockd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const helperEnv = "CILOCKD_TEST_HELPER"

// The helper's modes, sent after its pid so the test knows what to expect.
const (
	helperHold = 'h' // hold the connection until stdin closes
	helperAck  = 'a' // hold it until the test has looked it up and acks
	helperExit = 'x' // exit at once
)

// TestWindowsHelperProcess is not a test: it is the client a test starts as
// a separate process. It dials the address in its argument, writes its pid
// and mode, and then exits at once, waits for the test's ack, or holds the
// connection until stdin closes.
func TestWindowsHelperProcess(t *testing.T) {
	mode, addr, ok := strings.Cut(os.Getenv(helperEnv), " ")
	if !ok || len(mode) != 1 {
		t.Skip("helper process only")
	}
	c, err := dialRetry(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(2)
	}
	if err := binary.Write(c, binary.LittleEndian, windows.GetCurrentProcessId()); err != nil {
		fmt.Fprintln(os.Stderr, "write pid:", err)
		os.Exit(3)
	}
	if _, err := c.Write([]byte(mode)); err != nil {
		fmt.Fprintln(os.Stderr, "write mode:", err)
		os.Exit(3)
	}
	switch mode[0] {
	case helperHold:
		_, _ = io.Copy(io.Discard, os.Stdin)
	case helperAck:
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err != nil {
			fmt.Fprintln(os.Stderr, "ack:", err)
			os.Exit(4)
		}
	}
	// Close before exiting: a socket still open at process exit is reset,
	// and the reset can discard the pid before the test reads it.
	_ = c.(*net.TCPConn).CloseWrite()
	_ = c.Close()
	os.Exit(0)
}

// dialRetry dials addr, retrying while the listener's backlog is full (the
// stress test's clients can outrun its accept loop).
func dialRetry(addr string) (net.Conn, error) {
	var err error
	for i := 0; i < 100; i++ {
		var c net.Conn
		if c, err = net.Dial("tcp4", addr); err == nil || !errors.Is(err, windows.WSAECONNREFUSED) {
			return c, err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil, err
}

func startHelper(t *testing.T, mode byte, addr string) *exec.Cmd {
	t.Helper()
	return startHelperAs(t, mode, addr, 0)
}

// startHelperAs starts the helper with token as its primary token, or this
// process's when token is 0.
func startHelperAs(t *testing.T, mode byte, addr string, token windows.Token) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsHelperProcess$") //nolint:gosec // this test binary
	cmd.Env = append(os.Environ(), helperEnv+"="+string(mode)+" "+addr)
	if token != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token)}
	}
	if mode == helperHold {
		if _, err := cmd.StdinPipe(); err != nil {
			t.Fatal(err)
		}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// lookupResult is one accepted helper connection: what the resolver said
// about it, and the pid and mode the helper reported.
type lookupResult struct {
	caller   Caller
	elevated bool
	err      error
	pid      uint32
	mode     byte
}

// acceptAndLookup accepts one connection and reads the pid and mode the
// helper wrote, after resolving, so the lookup sees the connection before
// any read, and then acks a helper that waits for it. Its
// error is about the plumbing (accept, the pid read), never the lookup, and
// it does not fail the test itself, so a caller with goroutines running can
// stop them first.
func acceptAndLookup(r *Resolver, ln *net.TCPListener) (lookupResult, error) {
	if err := ln.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return lookupResult{}, err
	}
	c, err := ln.AcceptTCP()
	if err != nil {
		return lookupResult{}, err
	}
	defer func() { _ = c.Close() }()
	var res lookupResult
	res.caller, res.elevated, res.err = r.resolveConn(c)
	if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return lookupResult{}, err
	}
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return lookupResult{}, fmt.Errorf("helper pid: %w", err)
	}
	res.pid, res.mode = binary.LittleEndian.Uint32(hdr[:4]), hdr[4]
	if res.mode == helperAck {
		if _, err := c.Write([]byte{1}); err != nil {
			return lookupResult{}, fmt.Errorf("ack: %w", err)
		}
	}
	return res, nil
}

func cookiePID(t *testing.T, c Caller) (uint32, int64) {
	t.Helper()
	p, ts, ok := strings.Cut(c.Cookie, "@")
	pid, err1 := strconv.ParseUint(p, 10, 32)
	created, err2 := strconv.ParseInt(ts, 10, 64)
	if !ok || err1 != nil || err2 != nil {
		t.Fatalf("cookie %q is not pid@filetime", c.Cookie)
	}
	return uint32(pid), created
}

// U-W3: a client we start is named by its own pid, and the row's bind
// timestamp is a FILETIME no earlier than the client's creation and no later
// than now. This pins the unit the creation-time check compares.
func TestWindowsBindTimestampFollowsClientCreation(t *testing.T) {
	r := newTestResolver(t)
	ln := loopbackListener(t)
	cmd := startHelper(t, helperHold, ln.Addr().String())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	res, err := acceptAndLookup(r, ln)
	if err != nil {
		t.Fatal(err)
	}
	if res.err != nil {
		t.Fatalf("lookup of a live client: %v", res.err)
	}
	pid := res.pid
	gotPID, bound := cookiePID(t, res.caller)
	if gotPID != pid || pid != uint32(cmd.Process.Pid) { //nolint:gosec // a Windows pid is a DWORD
		t.Fatalf("named pid %d, helper says %d, started %d", gotPID, pid, cmd.Process.Pid)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var cr, ex, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &cr, &ex, &k, &u); err != nil {
		t.Fatal(err)
	}
	created := int64(cr.HighDateTime)<<32 | int64(cr.LowDateTime)
	now := windows.NsecToFiletime(time.Now().UnixNano())
	nowFT := int64(now.HighDateTime)<<32 | int64(now.LowDateTime)
	t.Logf("U-W3: process created %d, bound %d, now %d (FILETIME)", created, bound, nowFT)
	if !(created <= bound && bound <= nowFT) {
		t.Fatalf("bind timestamp %d is not between creation %d and now %d", bound, created, nowFT)
	}
}

// Decision 3: the resolver reports elevation. A client on this (elevated)
// process's token comes back elevated; the same account's filtered token,
// which is what an administrator's unelevated shell carries, comes back not
// elevated, under the same SID.
func TestWindowsResolverReportsElevation(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated test process (the cilockd-matrix Windows legs are)")
	}
	r := newTestResolver(t)
	filtered := filteredToken(t)
	for _, tc := range []struct {
		name  string
		token windows.Token
		want  bool
	}{{"elevated", 0, true}, {"filtered", filtered, false}} {
		ln := loopbackListener(t)
		cmd := startHelperAs(t, helperHold, ln.Addr().String(), tc.token)
		res, err := acceptAndLookup(r, ln)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if res.err != nil {
			t.Fatalf("%s: a live client was refused: %v", tc.name, res.err)
		}
		if res.elevated != tc.want || res.caller.UID != currentSIDForTest(t) {
			t.Errorf("%s: elevated=%v uid=%s, want elevated=%v uid=%s", tc.name, res.elevated, res.caller.UID, tc.want, currentSIDForTest(t))
		}
	}
}

// filteredToken is this process's token with administrators made deny-only
// and every privilege but SeChangeNotify removed (LUA_TOKEN plus
// DISABLE_MAX_PRIVILEGE), the shape UAC gives an administrator's unelevated
// processes. A restricted copy of our own token needs no
// SeAssignPrimaryTokenPrivilege to start a process with.
func filteredToken(t *testing.T) windows.Token {
	t.Helper()
	const disableMaxPrivilege, luaToken = 0x1, 0x4
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY, &self); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = self.Close() }()
	var out windows.Token
	r, _, err := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken").Call(
		uintptr(self), disableMaxPrivilege|luaToken, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&out))) //nolint:gosec // out is the HANDLE the call writes
	if r == 0 {
		t.Fatalf("CreateRestrictedToken: %v", err)
	}
	t.Cleanup(func() { _ = out.Close() })
	if out.IsElevated() {
		t.Fatal("the filtered token still reads as elevated; the test would prove nothing")
	}
	return out
}

func currentSIDForTest(t *testing.T) string {
	t.Helper()
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return tu.User.Sid.String()
}

// U-W4: a dual-stack client (an AF_INET6 socket with IPV6_V6ONLY off,
// connecting to ::ffff:127.0.0.1, which is Node's default) still appears in
// the IPv4 owner tables and resolves to this process.
func TestWindowsDualStackClientResolves(t *testing.T) {
	r := newTestResolver(t)
	ln := loopbackListener(t)
	s, err := windows.Socket(windows.AF_INET6, windows.SOCK_STREAM, windows.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.Closesocket(s) }()
	if err := windows.SetsockoptInt(s, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY, 0); err != nil {
		t.Fatal(err)
	}
	sa := &windows.SockaddrInet6{Port: ln.Addr().(*net.TCPAddr).Port}
	copy(sa.Addr[10:], []byte{0xff, 0xff, 127, 0, 0, 1})
	if err := windows.Connect(s, sa); err != nil {
		t.Fatal(err)
	}
	_ = ln.SetDeadline(time.Now().Add(10 * time.Second))
	srv, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	c, err := r.Lookup(srv)
	if err != nil {
		t.Fatalf("U-W4: dual-stack client did not resolve from the IPv4 tables: %v", err)
	}
	if pid, _ := cookiePID(t, c); pid != r.selfPID {
		t.Fatalf("U-W4: named pid %d, want %d", pid, r.selfPID)
	}
}

// W05 stress: 2,000 short-lived clients. Half exit as soon as they have
// connected: each of those lookups must name exactly that client or refuse,
// never another process, so exited owners, recycled pids and churned rows
// all land on the refusal side. The other half stay connected until the
// lookup is done, and each of those must be named, so the test cannot pass
// by refusing everything.
func TestWindowsPidReuseStressNeverNamesAnotherProcess(t *testing.T) {
	r := newTestResolver(t)
	ln := loopbackListener(t)
	const clients, parallel = 2000, 8
	work := make(chan int)
	done := make(chan struct{})
	helperErrs := make(chan error, clients)
	var wg sync.WaitGroup
	for w := 0; w < parallel; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				mode := string(helperExit)
				if i%2 == 0 {
					mode = string(helperAck)
				}
				cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsHelperProcess$") //nolint:gosec // this test binary
				cmd.Env = append(os.Environ(), helperEnv+"="+mode+" "+ln.Addr().String())
				if out, err := cmd.CombinedOutput(); err != nil {
					helperErrs <- fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(work)
		for i := 0; i < clients; i++ {
			select {
			case work <- i:
			case <-done:
				return
			}
		}
	}()
	var named, refused int
	var plumbing error
	for i := 0; i < clients; i++ {
		res, err := acceptAndLookup(r, ln)
		if err != nil {
			plumbing = fmt.Errorf("client %d: %w", i, err)
			break
		}
		if res.err != nil {
			if res.mode == helperAck {
				t.Errorf("live client pid %d was refused: %v", res.pid, res.err)
			}
			refused++
			continue
		}
		if got, _ := cookiePID(t, res.caller); got != res.pid {
			t.Errorf("connection from pid %d was named pid %d (%s)", res.pid, got, res.caller.UID)
			continue
		}
		named++
	}
	close(done)
	// Close the listener so a helper still dialing fails fast and every
	// worker returns before the test does.
	_ = ln.Close()
	wg.Wait()
	close(helperErrs)
	failed := 0
	for err := range helperErrs {
		if failed++; failed <= 5 {
			t.Errorf("helper: %v", err)
		}
	}
	if failed > 0 {
		t.Errorf("%d of %d helpers failed", failed, clients)
	}
	if plumbing != nil {
		t.Fatalf("after %d named and %d refused: %v", named, refused, plumbing)
	}
	t.Logf("%d clients: %d named correctly, %d refused", clients, named, refused)
}
