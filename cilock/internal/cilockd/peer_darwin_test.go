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

//go:build darwin

// jade:ring local

package cilockd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// These run against the real kernel. The cilockd matrix runs them natively
// on macos-15 (arm64) and macos-15-intel (x86_64), which is where the
// measured layout of macos.md §2.3 is proven on both architectures.

func TestMain(m *testing.M) {
	if addr := os.Getenv("CILOCKD_DARWIN_DIAL"); addr != "" {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			os.Exit(3)
		}
		// Hold the connection until the parent has looked it up.
		buf := make([]byte, 1)
		_, _ = c.Read(buf)
		os.Exit(0)
	}
	os.Exit(testhome.Main(m))
}

func t2tcp(t *testing.T, c net.Conn) *net.TCPConn {
	t.Helper()
	tc, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatalf("%T is not a TCP connection", c)
	}
	return tc
}

// TestCD26_DarwinSelfTestPassesAndAShiftedOffsetFails: the real self-test
// passes; with so_uid read four bytes late (onto so_last_pid) it fails, the
// daemon serves only the failed status reply, and state.json says so.
func TestCD26_DarwinSelfTestPassesAndAShiftedOffsetFails(t *testing.T) {
	if err := selfTest(context.Background(), systemSelfCheck); err != nil {
		t.Fatalf("self-test on %s/%s %s: %v", runtime.GOOS, runtime.GOARCH, osBuild(), err)
	}
	soUIDOffset = 68
	t.Cleanup(func() { soUIDOffset = 64 })
	id := NewIdentity(t.TempDir(), nil)
	if id.Check(context.Background()) {
		t.Fatal("the self-test passed with so_uid read from so_last_pid")
	}
	b, err := os.ReadFile(id.statePath)
	if err != nil || !strings.Contains(string(b), CodeIdentitySelfTestFailed) || !strings.Contains(string(b), "pcblist_n") {
		t.Fatalf("state.json: %s %v", b, err)
	}
	addr := serveIdentity(t, id)
	h := map[string]string{"Host": ListenAddr, "Content-Type": "application/json"}
	got := roundTrip(t, addr, http.MethodPost, "/mcp", h, statusCall)
	if !strings.Contains(string(got.body), CodeIdentitySelfTestFailed) {
		t.Fatalf("status with a shifted offset: %s", got.body)
	}
}

// TestDarwinLookupNamesAnotherProcess: a client in a separate process of the
// same uid is named with its own pid, so the answer is the client's socket
// and not the test's own. Where the kernel hides other processes' PCBs from
// this reader (macOS 27, unentitled: macos.md §2.2 step 5), the lookup must
// instead refuse as table-restricted. Which case holds is read from the raw
// table here, independently of the lookup, so neither branch is vacuous.
func TestDarwinLookupNamesAnotherProcess(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "CILOCKD_DARWIN_DIAL="+ln.Addr().String())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	l := newPcblist()
	if !tableShowsPeer(t, srv) {
		_, err := l.peer(t2tcp(t, srv))
		var pe *PeerError
		if !errors.As(err, &pe) || pe.Reason != reasonTableRestricted {
			t.Fatalf("the table hides the client's PCB on %s, but the lookup said %v; want reason %s", osBuild(), err, reasonTableRestricted)
		}
		t.Logf("%s hides other processes' PCBs from this reader: refused as %s", osBuild(), pe.Reason)
		return
	}
	dp, err := l.peer(t2tcp(t, srv))
	if err != nil {
		t.Fatal(err)
	}
	if int(dp.UID) != os.Getuid() || int(dp.LastPID) != cmd.Process.Pid || dp.Gencnt == 0 {
		t.Fatalf("named uid %d pid %d gencnt %d, want uid %d pid %d", dp.UID, dp.LastPID, dp.Gencnt, os.Getuid(), cmd.Process.Pid)
	}
	c, err := l.Lookup(t2tcp(t, srv))
	if err != nil || c.OS != "darwin" || c.UID != strconv.Itoa(os.Getuid()) || c.VerifiedBy != "pcblist_n" || c.Cookie != strconv.FormatUint(dp.Gencnt, 10) {
		t.Fatalf("caller %+v %v", c, err)
	}
}

// tableShowsPeer reads pcblist_n raw and reports whether it holds the PCB of
// srv's far end. It requires srv's own end to be there, so a table this
// process cannot parse or match at all fails here instead of passing as
// restricted.
func tableShowsPeer(t *testing.T, srv net.Conn) bool {
	t.Helper()
	b, err := unix.SysctlRaw(pcblistOID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parsePcblistN(b)
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddrPort(srv.LocalAddr().String())
	remote := netip.MustParseAddrPort(srv.RemoteAddr().String())
	var ours, peer bool
	for _, r := range rows {
		ours = ours || (unmap(r.local) == local && unmap(r.remote) == remote)
		peer = peer || (unmap(r.local) == remote && unmap(r.remote) == local)
	}
	if !ours {
		t.Fatalf("%s holds no row for our own end %s->%s", pcblistOID, local, remote)
	}
	return peer
}

// TestDarwinLookupDualStackClient: an AF_INET6 socket with IPV6_V6ONLY off,
// connected to ::ffff:127.0.0.1, is resolved (macos.md §2.3: family 30,
// inp_vflag IPv4).
func TestDarwinLookupDualStackClient(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("no AF_INET6: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0); err != nil {
		t.Fatal(err)
	}
	sa := &unix.SockaddrInet6{Port: ln.Addr().(*net.TCPAddr).Port}
	copy(sa.Addr[:], net.ParseIP("::ffff:127.0.0.1").To16())
	if err := unix.Connect(fd, sa); err != nil {
		t.Fatal(err)
	}
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	dp, err := newPcblist().peer(t2tcp(t, srv))
	if err != nil || int(dp.UID) != os.Getuid() || int(dp.LastPID) != os.Getpid() {
		t.Fatalf("dual-stack client: %+v %v", dp, err)
	}
}

// TestDarwinLookupRefusesAClosedPeer: once the client has closed, its PCB
// leaves ESTABLISHED and the lookup refuses rather than naming it.
func TestDarwinLookupRefusesAClosedPeer(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	_ = c.Close()
	l := newPcblist()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err = l.peer(t2tcp(t, srv))
		if err != nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err == nil {
		t.Fatal("a closed client was still named")
	}
}

// TestDarwinTableHasNoParseSurprise reads this host's whole table: every
// record on a real Mac must parse, or the self-test would fail everywhere.
func TestDarwinTableHasNoParseSurprise(t *testing.T) {
	b, err := unix.SysctlRaw(pcblistOID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parsePcblistN(b)
	if err != nil {
		t.Fatalf("%s on %s/%s: %v", pcblistOID, runtime.GOOS, runtime.GOARCH, err)
	}
	t.Logf("%s: %d bytes, %d PCBs, %s/%s %s", pcblistOID, len(b), len(rows), runtime.GOOS, runtime.GOARCH, osBuild())
}
