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

//go:build linux

// jade:ring local

package cilockd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"golang.org/x/sys/unix"
)

// TestMain doubles as a helper that listens, accepts one connection, and
// prints what the lookup says about it. The cross-uid and user-namespace
// tests run it as another uid or in another user namespace.
func TestMain(m *testing.M) {
	if os.Getenv("CILOCKD_PEER_HELPER") == "dial" {
		if _, err := net.Dial("tcp4", os.Getenv("CILOCKD_PEER_ADDR")); err != nil {
			os.Exit(1)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	if os.Getenv("CILOCKD_PEER_HELPER") == "serve" {
		os.Exit(serveHelper())
	}
	code := testhome.Main(m)
	if helperPath != "" {
		_ = os.RemoveAll(filepath.Dir(helperPath))
	}
	os.Exit(code)
}

// helperReadFile is os.ReadFile, except that in a user namespace the kernel
// answers a read of /proc/sys/kernel/overflowuid with EIO (seen on CI). The
// helper then assumes the default 65534, which resolvePeer refuses on its
// own, so the test still checks that the munged uid is refused.
func helperReadFile(p string) ([]byte, error) {
	b, err := os.ReadFile(p)
	if err != nil && p == procOverflowUID {
		return []byte("65534\n"), nil
	}
	return b, err
}

var (
	helperOnce sync.Once
	helperPath string
	helperErr  error
)

// helperBinary is a copy of the test binary that other uids can execute: the
// go test build directory is 0700 to its owner. It goes under /tmp, not
// $TMPDIR, because the redtest harness gives each run a 0700 TMPDIR that the
// other uids cannot traverse (jade/internal/cilockdredtest/vm.go).
func helperBinary(t *testing.T) string {
	t.Helper()
	helperOnce.Do(func() {
		var dir string
		if dir, helperErr = os.MkdirTemp("/tmp", "cilockd-helper-"); helperErr != nil {
			return
		}
		b, err := os.ReadFile(os.Args[0])
		if err != nil {
			helperErr = err
			return
		}
		helperPath = filepath.Join(dir, "cilockd.test")
		helperErr = errors.Join(os.WriteFile(helperPath, b, 0o755), os.Chmod(helperPath, 0o755), os.Chmod(dir, 0o755)) //nolint:gosec // other uids run it on purpose
	})
	if helperErr != nil {
		t.Skipf("helper binary: %v", helperErr)
	}
	return helperPath
}

func serveHelper() int {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fmt.Println("error", err)
		return 1
	}
	fmt.Println(ln.Addr().String())
	c, err := ln.AcceptTCP()
	if err != nil {
		return 1
	}
	out := map[string]any{}
	if l, err := newSockDiag(helperReadFile); err != nil {
		out["reason"] = "newlookup: " + err.Error()
	} else if id, err := l.peer(c); err != nil {
		var pe *PeerError
		errors.As(err, &pe)
		out["reason"] = pe.Reason
	} else {
		out["uid"] = id.UID
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return 0
}

// pair returns a dialed client and the server end the lookup is driven on.
func pair(t *testing.T, network, dialAddr string) (client, srv *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	port := ln.Addr().(*net.TCPAddr).Port
	var nc net.Conn
	if network == "tcp6" {
		// Go dials a v4-mapped address from AF_INET, so build the AF_INET6
		// socket a dual-stack client (Node, Python) would use by hand.
		nc = dialMapped(t, port)
	} else if nc, err = net.Dial(network, net.JoinHostPort(dialAddr, strconv.Itoa(port))); err != nil {
		t.Fatal(err)
	}
	srv, err = ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nc.Close(); _ = srv.Close() })
	return nc.(*net.TCPConn), srv
}

func dialMapped(t *testing.T, port int) net.Conn {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no AF_INET6 on this host: %v", err)
	}
	sa := &syscall.SockaddrInet6{Port: port, Addr: [16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 1}}
	if err := syscall.Connect(fd, sa); err != nil {
		_ = syscall.Close(fd)
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "v4-mapped")
	defer func() { _ = f.Close() }()
	nc, err := net.FileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	return nc
}

func newTestLookup(t *testing.T) *sockDiag {
	t.Helper()
	l, err := newSockDiag(os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func wantReason(t *testing.T, id kernelPeer, err error, reason string) {
	t.Helper()
	var pe *PeerError
	if !errors.As(err, &pe) || pe.Reason != reason || id != (kernelPeer{}) {
		t.Fatalf("got %+v, %v; want refusal %s and no identity", id, err, reason)
	}
}

// TestCD26_LookupNamesOurOwnSocket: the kernel's answer for a loopback pair is
// our uid and the inode /proc/self/fd names, from an AF_INET client and from
// an AF_INET6 client reaching 127.0.0.1 through a v4-mapped address.
func TestCD26_LookupNamesOurOwnSocket(t *testing.T) {
	l := newTestLookup(t)
	for _, c := range []struct{ network, addr string }{{"tcp4", "127.0.0.1"}, {"tcp6", "::ffff:127.0.0.1"}} {
		t.Run(c.network, func(t *testing.T) {
			client, srv := pair(t, c.network, c.addr)
			rc, _ := client.SyscallConn()
			var domain int
			_ = rc.Control(func(fd uintptr) { domain, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN) })
			if want := map[string]int{"tcp4": unix.AF_INET, "tcp6": unix.AF_INET6}[c.network]; domain != want {
				t.Fatalf("client socket family %d, want %d", domain, want)
			}
			want, err := socketInode(client)
			if err != nil {
				t.Fatal(err)
			}
			// The kernel answers the AF_INET request with the socket's own
			// family, so the v4-mapped case really takes the AF_INET6 path.
			d, err := diagLookup(netip.MustParseAddrPort(srv.LocalAddr().String()), netip.MustParseAddrPort(srv.RemoteAddr().String()))
			if wantFam := map[string]uint8{"tcp4": afInet, "tcp6": afInet6}[c.network]; err != nil || d.family != wantFam {
				t.Fatalf("inet_diag family %d, %v; want %d", d.family, err, wantFam)
			}
			id, err := l.peer(srv)
			if err != nil || int64(id.UID) != int64(os.Getuid()) || id.Inode != want || id.Cookie == 0 {
				t.Fatalf("got %+v, %v; want uid %d inode %d", id, err, os.Getuid(), want)
			}
			// The OS-neutral form, through the PeerLookup interface.
			var pl PeerLookup = l
			c, err := pl.Lookup(srv)
			me, _ := user.Current()
			if err != nil || c.OS != "linux" || c.UID != strconv.Itoa(os.Getuid()) || c.VerifiedBy != mcptools.VerifiedBySockDiag ||
				c.Cookie != strconv.FormatUint(id.Cookie, 10) || me == nil || c.Username != me.Username {
				t.Fatalf("Caller %+v, %v", c, err)
			}
		})
	}
}

// TestCD26_ClosedPeerAndReusedPortRefuse: once the peer closes, the stale
// connection never yields an identity, even after a new socket takes the same
// 4-tuple; the new connection names its own socket.
func TestCD26_ClosedPeerAndReusedPortRefuse(t *testing.T) {
	l := newTestLookup(t)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	dial := func(localPort int) (*net.TCPConn, *net.TCPConn) {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: localPort}}
		nc, err := d.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		srv, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = nc.Close(); _ = srv.Close() })
		return nc.(*net.TCPConn), srv
	}
	c1, s1 := dial(0)
	first, err := l.peer(s1)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.SetLinger(0) // RST: no TIME_WAIT holds the port
	_ = c1.Close()
	_ = s1.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, s1)
	id, err := l.peer(s1)
	wantReason(t, id, err, reasonSelfNotEstablished)
	c2, s2 := dial(c1.LocalAddr().(*net.TCPAddr).Port)
	if s2.RemoteAddr().String() != c1.LocalAddr().String() {
		t.Fatalf("the second client did not reuse the 4-tuple: %s", s2.RemoteAddr())
	}
	id, err = l.peer(s1)
	wantReason(t, id, err, reasonSelfNotEstablished)
	want, _ := socketInode(c2)
	second, err := l.peer(s2)
	if err != nil || second.Inode != want || second.Cookie == first.Cookie {
		t.Fatalf("reused tuple: %+v, %v; want inode %d and a new cookie", second, err, want)
	}
}

// TestCD26_TupleSwappedMidLookupRefuses: the peer resets and a new socket
// takes the same 4-tuple between the lookup's first and last read. Both
// sources then agree on the new socket, and only the closing re-check of our
// own state stops its uid from being attributed to the old connection.
func TestCD26_TupleSwappedMidLookupRefuses(t *testing.T) {
	// The swap redials from the first connection's port. On a busy host
	// another socket can take that port in between; that run proves nothing
	// either way, so it is repeated on a fresh pair rather than failed.
	for range 5 {
		if tupleSwapRefuses(t) {
			return
		}
	}
	t.Fatal("the swapped tuple's port was taken on every attempt")
}

// tupleSwapRefuses runs one swap and reports whether it ran; false means the
// redial found the port taken.
func tupleSwapRefuses(t *testing.T) bool {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c1, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	s1, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	swapped, taken := false, false
	l, err := newSockDiag(func(p string) ([]byte, error) {
		if p == procNetTCP && !swapped {
			swapped = true
			_ = c1.SetLinger(0)
			_ = c1.Close()
			_ = s1.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.Copy(io.Discard, s1)
			c2, err := net.DialTCP("tcp4", c1.LocalAddr().(*net.TCPAddr), ln.Addr().(*net.TCPAddr))
			if errors.Is(err, syscall.EADDRINUSE) {
				taken = true
				return os.ReadFile(p)
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c2.Close() })
			s2, err := ln.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s2.Close() })
		}
		return os.ReadFile(p)
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := l.peer(s1)
	if !swapped {
		t.Fatal("the swap did not run")
	}
	if taken {
		return false
	}
	wantReason(t, id, err, reasonSelfNotEstablished)
	return true
}

// TestCD26_KernelTimeWaitRowIsNotRoot: a real TIME_WAIT row comes back from
// inet_diag with uid 0 and inode 0, and the ESTABLISHED gate refuses it.
func TestCD26_KernelTimeWaitRowIsNotRoot(t *testing.T) {
	l := newTestLookup(t)
	client, srv := pair(t, "tcp4", "127.0.0.1")
	local := netip.MustParseAddrPort(srv.LocalAddr().String())
	remote := netip.MustParseAddrPort(srv.RemoteAddr().String())
	_ = client.Close() // the client closes first, so its socket enters TIME_WAIT
	_ = srv.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, srv)
	_ = srv.Close()
	var d diagRow
	var err error
	for i := 0; i < 50; i++ {
		if d, err = diagLookup(local, remote); err == nil && d.state == 6 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || d.state != 6 || d.uid != 0 || d.inode != 0 {
		t.Fatalf("want the kernel's TIME_WAIT row (state 6, uid 0, inode 0), got %+v, %v", d, err)
	}
	b, _ := os.ReadFile(procNetTCP)
	rows, _ := parseProcNetTCP(b)
	id, err := resolvePeer(local, remote, d, rows, l.overflowUID)
	wantReason(t, id, err, reasonPeerNotEstablished)
}

// TestCD26_LookupErrorsRefuse: a tuple the kernel has no row for is ENOENT,
// and an unreadable or malformed /proc/net/tcp is a refusal, never a uid.
func TestCD26_LookupErrorsRefuse(t *testing.T) {
	_, err := diagLookup(netip.MustParseAddrPort("127.0.0.1:1"), netip.MustParseAddrPort("127.0.0.1:2"))
	if !strings.Contains(fmt.Sprint(err), "errno 2") {
		t.Fatalf("absent row: %v, want ENOENT", err)
	}
	_, srv := pair(t, "tcp4", "127.0.0.1")
	for name, read := range map[string]func(string) ([]byte, error){
		"unreadable": func(string) ([]byte, error) { return nil, os.ErrPermission },
		"malformed":  func(string) ([]byte, error) { return []byte("garbage\n"), nil },
		"empty":      func(string) ([]byte, error) { return nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			id, err := (&sockDiag{overflowUID: 65534, readFile: read}).peer(srv)
			wantReason(t, id, err, reasonLookupError)
		})
	}
	if _, err := newSockDiag(func(string) ([]byte, error) { return nil, os.ErrPermission }); err == nil {
		t.Fatal("an unreadable overflowuid built a lookup")
	}
	if _, err := newSockDiag(func(string) ([]byte, error) { return []byte("-1\n"), nil }); err == nil {
		t.Fatal("a malformed overflowuid built a lookup")
	}
}

// TestCD9_LookupReadsOnlyTheConnectionTables is test 9 at run time.
func TestCD9_LookupReadsOnlyTheConnectionTables(t *testing.T) {
	var read []string
	l, err := newSockDiag(func(p string) ([]byte, error) { read = append(read, p); return os.ReadFile(p) })
	if err != nil {
		t.Fatal(err)
	}
	_, srv := pair(t, "tcp4", "127.0.0.1")
	if _, err := l.peer(srv); err != nil {
		t.Fatal(err)
	}
	if strings.Join(read, " ") != procOverflowUID+" "+procNetTCP+" "+procNetTCP6 {
		t.Fatalf("the lookup read %v", read)
	}
}

// runHelper starts the serve helper with attr and returns its address and a
// reader for its verdict line.
func runHelper(t *testing.T, attr *syscall.SysProcAttr) (string, *bufio.Reader) {
	t.Helper()
	cmd := exec.Command(helperBinary(t), "-test.run=^$")
	cmd.Env = append(os.Environ(), "CILOCKD_PEER_HELPER=serve")
	cmd.SysProcAttr = attr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("helper: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	r := bufio.NewReader(out)
	addr, err := r.ReadString('\n')
	if err != nil || strings.HasPrefix(addr, "error") {
		t.Skipf("helper did not listen: %q %v", addr, err)
	}
	return strings.TrimSpace(addr), r
}

func helperVerdict(t *testing.T, r *bufio.Reader) map[string]any {
	t.Helper()
	line, err := r.ReadString('\n')
	var v map[string]any
	if err != nil || json.Unmarshal([]byte(line), &v) != nil {
		t.Fatalf("helper verdict %q: %v", line, err)
	}
	return v
}

// dialAs connects to addr from the test binary re-run as uid, which holds the
// connection open until it is killed.
func dialAs(t *testing.T, uid uint32, addr string) {
	t.Helper()
	cmd := exec.Command(helperBinary(t), "-test.run=^$")
	cmd.Env = append(os.Environ(), "CILOCKD_PEER_HELPER=dial", "CILOCKD_PEER_ADDR="+addr)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
}

// TestCD26_UnprivilegedLookupReadsOtherUIDs (root): a lookup running as an
// unprivileged uid reads a root peer as 0 and another unprivileged peer as its
// own uid. Refusing uid 0 and the daemon uid is the accept wrapper's job (P06).
func TestCD26_UnprivilegedLookupReadsOtherUIDs(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to run the lookup and the peer as two other uids")
	}
	for _, peer := range []uint32{0, 1002} {
		addr, r := runHelper(t, &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1001, Gid: 1001}})
		if peer == 0 {
			c, err := net.Dial("tcp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
		} else {
			dialAs(t, peer, addr)
		}
		if v := helperVerdict(t, r); v["uid"] != float64(peer) {
			t.Fatalf("lookup as uid 1001 of a uid %d peer: %v", peer, v)
		}
	}
}

// TestCD26_UnmappedUserNamespacePeerIsOverflowUID: a lookup in a user
// namespace that does not map the peer's uid sees overflowuid and refuses.
func TestCD26_UnmappedUserNamespacePeerIsOverflowUID(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to map a uid other than its own")
	}
	addr, r := runHelper(t, &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: 4000, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: 4000, Size: 1}},
	})
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if v := helperVerdict(t, r); v["reason"] != reasonOverflowUID {
		t.Fatalf("unmapped peer: %v, want %s", v, reasonOverflowUID)
	}
}
