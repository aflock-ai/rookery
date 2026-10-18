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

package cilockd

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// The only procfs paths this package reads. No path is ever built from a
// peer's pid: no decision reads /proc/<pid> (cilockd.md §3.1, test 9).
const (
	procNetTCP      = "/proc/net/tcp"
	procNetTCP6     = "/proc/net/tcp6"
	procOverflowUID = "/proc/sys/kernel/overflowuid"
	procSelfFD      = "/proc/self/fd/"
)

var diagSeq atomic.Uint32

// sockDiag is the Linux PeerLookup: the kernel connection table (cilockd.md
// §3.1). readFile is the only way it touches procfs, so a test can see every
// path it reads.
type sockDiag struct {
	overflowUID uint32
	readFile    func(string) ([]byte, error)
}

var _ PeerLookup = (*sockDiag)(nil)

// NewPeerLookup reads the kernel's overflowuid. Unreadable is an error: the
// lookup must know which uid means "unmapped" before it can refuse it.
func NewPeerLookup() (PeerLookup, error) {
	l, err := newSockDiag(os.ReadFile)
	if err != nil {
		return nil, err
	}
	return l, nil
}

func newSockDiag(readFile func(string) ([]byte, error)) (*sockDiag, error) {
	b, err := readFile(procOverflowUID)
	if err != nil {
		return nil, fmt.Errorf("cilockd: read overflowuid: %w", err)
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	if err != nil {
		return nil, fmt.Errorf("cilockd: parse overflowuid %q: %w", b, err)
	}
	return &sockDiag{overflowUID: uint32(v), readFile: readFile}, nil
}

// Lookup is peer in the OS-neutral form. The username is display only: an
// unresolvable uid (no passwd entry, or one only NSS knows in a static
// build) leaves it empty and refuses nothing.
func (l *sockDiag) Lookup(c *net.TCPConn) (Caller, error) {
	kp, err := l.peer(c)
	if err != nil {
		return Caller{}, err
	}
	var name string
	if u, err := user.LookupId(strconv.FormatUint(uint64(kp.UID), 10)); err == nil {
		name = u.Username
	}
	return kp.caller(name), nil
}

// peer identifies the socket at the far end of c, an accepted loopback TCP
// connection. Every failure is a *PeerError; none returns a uid.
func (l *sockDiag) peer(c *net.TCPConn) (kernelPeer, error) {
	local, err1 := netip.ParseAddrPort(c.LocalAddr().String())
	remote, err2 := netip.ParseAddrPort(c.RemoteAddr().String())
	if err1 != nil || err2 != nil {
		return kernelPeer{}, peerErr(reasonLookupError, "unparseable connection addresses")
	}
	local, remote = unmap(local), unmap(remote)
	if !local.Addr().IsLoopback() || !remote.Addr().IsLoopback() {
		return kernelPeer{}, peerErr(reasonNotLoopback, "local %s remote %s", local, remote)
	}
	if err := ownStateEstablished(c); err != nil {
		return kernelPeer{}, err
	}
	var rows []procRow
	for _, path := range []string{procNetTCP, procNetTCP6} {
		b, err := l.readFile(path)
		if err != nil {
			return kernelPeer{}, peerErr(reasonLookupError, "read %s: %v", path, err)
		}
		r, err := parseProcNetTCP(b)
		if err != nil {
			return kernelPeer{}, peerErr(reasonLookupError, "%s: %v", path, err)
		}
		rows = append(rows, r...)
	}
	d, err := diagLookup(local, remote)
	if err != nil {
		return kernelPeer{}, err
	}
	// Our socket must still be ESTABLISHED after both reads. A socket never
	// returns to ESTABLISHED, so it held the 4-tuple throughout, and no other
	// socket can have answered for that tuple while we read (a peer that
	// reset and was replaced mid-lookup is refused here).
	if err := ownStateEstablished(c); err != nil {
		return kernelPeer{}, err
	}
	return resolvePeer(local, remote, d, rows, l.overflowUID)
}

// ownStateEstablished is §3.1 step 2: TCP_INFO on our own accepted socket.
func ownStateEstablished(c *net.TCPConn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return peerErr(reasonLookupError, "syscall conn: %v", err)
	}
	var info *unix.TCPInfo
	var serr error
	if err := rc.Control(func(fd uintptr) {
		info, serr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || serr != nil {
		return peerErr(reasonLookupError, "TCP_INFO: %v %v", err, serr)
	}
	if info.State != tcpEstablished {
		return peerErr(reasonSelfNotEstablished, "our socket is in state %d", info.State)
	}
	return nil
}

// diagLookup sends one exact SOCK_DIAG_BY_FAMILY request and reads one reply,
// which must come from the kernel (netlink port 0).
func diagLookup(local, remote netip.AddrPort) (diagRow, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return diagRow{}, peerErr(reasonLookupError, "netlink socket: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()
	tv := unix.NsecToTimeval(int64(2 * time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return diagRow{}, peerErr(reasonLookupError, "netlink timeout: %v", err)
	}
	seq := diagSeq.Add(1)
	if err := unix.Sendto(fd, encodeDiagRequest(seq, local, remote, noCookie), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return diagRow{}, peerErr(reasonLookupError, "netlink send: %v", err)
	}
	buf := make([]byte, 8192)
	n, from, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return diagRow{}, peerErr(reasonLookupError, "netlink recv: %v", err)
	}
	if nl, ok := from.(*unix.SockaddrNetlink); !ok || nl.Pid != 0 {
		return diagRow{}, peerErr(reasonLookupError, "netlink reply not from the kernel")
	}
	return decodeDiagReply(buf[:n], seq)
}

// socketInode is the inode of c's own socket, read the way §3.2 names it:
// the socket:[N] link in /proc/self/fd.
func socketInode(c *net.TCPConn) (uint32, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var link string
	var lerr error
	if err := rc.Control(func(fd uintptr) {
		link, lerr = os.Readlink(procSelfFD + strconv.Itoa(int(fd)))
	}); err != nil {
		return 0, err
	}
	if lerr != nil {
		return 0, lerr
	}
	s, ok := strings.CutPrefix(link, "socket:[")
	s, ok2 := strings.CutSuffix(s, "]")
	v, err := strconv.ParseUint(s, 10, 32)
	if !ok || !ok2 || err != nil || v == 0 {
		return 0, fmt.Errorf("cilockd: %q is not a socket link", link)
	}
	return uint32(v), nil
}
