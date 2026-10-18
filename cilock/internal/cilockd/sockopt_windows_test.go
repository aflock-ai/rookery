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
	"context"
	"net"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func boundPort(ln net.Listener) string {
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

// reuseAddrListen binds addr asking for SO_REUSEADDR: the socket-hijack case
// SO_EXCLUSIVEADDRUSE exists to stop.
func reuseAddrListen(addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	return lc.Listen(context.Background(), "tcp4", addr)
}

// W02: the option is really set on the bound socket. Reading it back means a
// wrong constant (the define is not in x/sys) fails here instead of shipping
// a listener with no squat protection.
func TestWindowsListenerReadsBackExclusiveAddrUse(t *testing.T) {
	ln, err := bind(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	rc, err := ln.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		got, gerr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, soExclusiveAddrUse)
	}); err != nil {
		t.Fatal(err)
	}
	if gerr != nil || got != 1 {
		t.Fatalf("SO_EXCLUSIVEADDRUSE read back %d, err %v; want 1", got, gerr)
	}
}

// W02: with the daemon address bound, a second bind of it fails, plain or
// with SO_REUSEADDR. Same account, so this tests the option and not Windows'
// cross-account rule. A wildcard bind of the same port is allowed alongside
// it (Windows Server 2025 accepts it), so the property checked for that one
// is §5.4's: it never answers a client of the daemon address.
func TestWindowsSecondBindOfTheDaemonAddressFails(t *testing.T) {
	ln, err := bind(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	addr := "127.0.0.1:" + boundPort(ln)

	if ln2, err := bind(context.Background(), addr); err == nil {
		_ = ln2.Close()
		t.Error("a second exclusive bind of the daemon address succeeded")
	}
	if ln3, err := reuseAddrListen(addr); err == nil {
		_ = ln3.Close()
		t.Error("a SO_REUSEADDR bind took the daemon address")
	}
	if wild, err := net.Listen("tcp4", "0.0.0.0:"+boundPort(ln)); err == nil {
		defer func() { _ = wild.Close() }()
		requireDaemonAnswers(t, ln, wild, addr)
	}
}

// requireDaemonAnswers dials addr and fails if the connection is accepted by
// other instead of daemon.
func requireDaemonAnswers(t *testing.T, daemon, other net.Listener, addr string) {
	t.Helper()
	got := make(chan net.Listener, 2)
	for _, l := range []net.Listener{daemon, other} {
		go func(l net.Listener) {
			if c, err := l.Accept(); err == nil {
				_ = c.Close()
				got <- l
			}
		}(l)
	}
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if first := <-got; first != daemon {
		t.Fatal("a connection to the daemon address was accepted by the wildcard listener")
	}
}

// §5.4: a wildcard squatter holding the port before the daemon starts must
// never answer for 127.0.0.1. Windows may refuse our bind (the service then
// fails to start, W03) or let the more specific bind win; both are safe. Not
// safe: our bind succeeding while connections reach the squatter.
func TestWindowsWildcardSquatterNeverAnswersForTheDaemon(t *testing.T) {
	squat, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = squat.Close() }()
	addr := "127.0.0.1:" + boundPort(squat)
	ln, err := bind(context.Background(), addr)
	if err != nil {
		t.Logf("bind refused with a wildcard squatter present (%v): fail closed", err)
		return
	}
	defer func() { _ = ln.Close() }()
	requireDaemonAnswers(t, ln, squat, addr)
}

// Negative control: a listener bound without the option can be joined by a
// SO_REUSEADDR socket, which is what makes the test above mean something. If
// Windows ever refuses this too, the control is logged rather than failed:
// the exclusive test still holds, it just no longer distinguishes.
func TestWindowsReuseAddrJoinsAnUnprotectedListener(t *testing.T) {
	plain, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Close() }()
	ln, err := reuseAddrListen("127.0.0.1:" + boundPort(plain))
	if err != nil {
		t.Logf("SO_REUSEADDR could not join an unprotected listener here (%v); the control does not discriminate on this host", err)
		return
	}
	_ = ln.Close()
}
