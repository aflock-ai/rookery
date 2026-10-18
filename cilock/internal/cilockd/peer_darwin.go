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

package cilockd

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

const pcblistOID = "net.inet.tcp.pcblist_n"

// pcblist is the darwin PeerLookup: the kernel connection table
// (docs/design/cilockd/macos.md §2.2). read and kinfo are the only ways it
// touches the kernel, so a test can see and replace each.
type pcblist struct {
	read  func() ([]byte, error)
	kinfo func(pid int32) (uint32, error)
}

var _ PeerLookup = (*pcblist)(nil)

// NewPeerLookup returns the darwin lookup. It needs no setup: the table is
// readable by any uid (cilockd.md §3.2 step 2).
func NewPeerLookup() (PeerLookup, error) { return newPcblist(), nil }

func newPcblist() *pcblist {
	return &pcblist{read: func() ([]byte, error) { return unix.SysctlRaw(pcblistOID) }, kinfo: kinfoUID}
}

// kinfoUID is the effective uid kern.proc.pid reports for pid. An exited pid
// is an error from the sysctl, never a zero uid.
func kinfoUID(pid int32) (uint32, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
	if err != nil {
		return 0, err
	}
	if kp.Proc.P_pid != pid {
		return 0, fmt.Errorf("kern.proc.pid %d answered for pid %d", pid, kp.Proc.P_pid)
	}
	return kp.Eproc.Ucred.Uid, nil
}

// Lookup is peer in the OS-neutral form. The username is display only.
func (l *pcblist) Lookup(c *net.TCPConn) (Caller, error) {
	dp, err := l.peer(c)
	if err != nil {
		return Caller{}, err
	}
	var name string
	if u, err := user.LookupId(strconv.FormatUint(uint64(dp.UID), 10)); err == nil {
		name = u.Username
	}
	return dp.caller(name), nil
}

// peer identifies the socket at the far end of c. Every failure is a
// *PeerError; none returns a uid.
func (l *pcblist) peer(c *net.TCPConn) (darwinPeer, error) {
	local, err1 := netip.ParseAddrPort(c.LocalAddr().String())
	remote, err2 := netip.ParseAddrPort(c.RemoteAddr().String())
	if err1 != nil || err2 != nil {
		return darwinPeer{}, peerErr(reasonLookupError, "unparseable connection addresses")
	}
	local, remote = unmap(local), unmap(remote)
	if !local.Addr().IsLoopback() || !remote.Addr().IsLoopback() {
		return darwinPeer{}, peerErr(reasonNotLoopback, "local %s remote %s", local, remote)
	}
	if err := ownStateEstablished(c); err != nil {
		return darwinPeer{}, err
	}
	before, err := l.rows()
	if err != nil {
		return darwinPeer{}, err
	}
	dp, err := resolveDarwinPeer(local, remote, before, l.kinfo, l.rows)
	if err != nil {
		return darwinPeer{}, err
	}
	// Our socket must still be ESTABLISHED after both reads. A socket never
	// returns to ESTABLISHED, so it held the 4-tuple throughout (the argument
	// peer_linux.go makes for Linux).
	if err := ownStateEstablished(c); err != nil {
		return darwinPeer{}, err
	}
	return dp, nil
}

func (l *pcblist) rows() ([]pcbRow, error) {
	b, err := l.read()
	if err != nil {
		return nil, peerErr(reasonLookupError, "sysctl %s: %v", pcblistOID, err)
	}
	r, err := parsePcblistN(b)
	if err != nil {
		return nil, peerErr(reasonLookupError, "%v", err)
	}
	return r, nil
}

// ownStateEstablished is §2.2 step 2: TCP_CONNECTION_INFO on our own socket.
func ownStateEstablished(c *net.TCPConn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return peerErr(reasonLookupError, "syscall conn: %v", err)
	}
	var info *unix.TCPConnectionInfo
	var serr error
	if err := rc.Control(func(fd uintptr) {
		info, serr = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
	}); err != nil || serr != nil {
		return peerErr(reasonLookupError, "TCP_CONNECTION_INFO: %v %v", err, serr)
	}
	if info.State != tcpsEstablished {
		return peerErr(reasonSelfNotEstablished, "our socket is in state %d", info.State)
	}
	return nil
}

// osBuild names the macOS build for the self-test-failed reply.
func osBuild() string {
	v, err := unix.Sysctl("kern.osversion")
	if err != nil {
		return "darwin unknown"
	}
	return "darwin " + v
}

// systemSelfCheck requires the lookup to name this process's own uid and pid
// for the dialing socket (cilockd.md §3.2; macos.md §2.4).
func systemSelfCheck(client, srv *net.TCPConn) error {
	dp, err := newPcblist().peer(srv)
	if err != nil {
		return err
	}
	uid, pid := os.Getuid(), os.Getpid()
	if int64(dp.UID) != int64(uid) || int64(dp.LastPID) != int64(pid) {
		return fmt.Errorf("lookup named uid %d pid %d for our own socket %s, uid %d pid %d", dp.UID, dp.LastPID, client.LocalAddr(), uid, pid)
	}
	return nil
}
