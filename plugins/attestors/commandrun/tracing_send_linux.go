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

//go:build linux

package commandrun

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/aflock-ai/rookery/attestation/log"
	"golang.org/x/sys/unix"
)

// The ptrace backend's send decoders (#14848). Every send that names a
// destination is recorded under sendSyscall, the name the eBPF backend gives
// it, and a destination the tracer could not read is recorded as
// UnobservedConnection: the send happened, so it is egress nobody could
// name, never no egress. A send that names no destination (NULL, or a zero
// length, which the kernel treats as NULL) is on a connected socket: the
// sender's own connect() is its record, and a peer some other process
// connected is recorded on the sender (recordConnectedSend, #15457).

const (
	// sockaddrStorageLen is sizeof(struct sockaddr_storage): the kernel
	// clamps a longer msg_namelen to it (copy_msghdr_from_user).
	sockaddrStorageLen = 128
	// uioMaxIOV is UIO_MAXIOV: the kernel clamps sendmmsg's vlen to it.
	uioMaxIOV = 1024
)

// pidfdGetfd is unix.PidfdGetfd; a test replaces it to drive the /proc path
// on a host whose seccomp profile admits the copy.
var pidfdGetfd = unix.PidfdGetfd

// pidfdThread is PIDFD_THREAD (include/uapi/linux/pidfd.h): a pidfd for
// the named thread rather than its thread group. Its value is O_EXCL.
const pidfdThread = unix.O_EXCL

var (
	ptrSize = int(unsafe.Sizeof(uintptr(0)))
	// msghdrNamelenOff is offsetof(struct msghdr, msg_namelen); msg_name
	// is at 0. Tracer and tracee share the native ABI.
	msghdrNamelenOff = int(unsafe.Offsetof(unix.Msghdr{}.Namelen))
	// mmsghdrLen is sizeof(struct mmsghdr): a msghdr plus a uint32
	// msg_len, padded to pointer alignment.
	mmsghdrLen = (int(unsafe.Sizeof(unix.Msghdr{})) + 4 + ptrSize - 1) &^ (ptrSize - 1)
)

// handleSendto records sendto(fd, buf, len, flags, dest_addr, addrlen). A
// zero addrlen is no destination, as for sendmsg: move_addr_to_kernel copies
// nothing, and a connected socket sends to its peer. The kernel reads addrlen
// as an int, so only its low 32 bits count.
func (p *ptraceContext) handleSendto(pid, fd int, addr, addrLen uintptr) {
	if addr == 0 || uint32(addrLen) == 0 { //nolint:gosec // G115: addrlen's low 32 bits, as the kernel reads them
		p.recordConnectedSend(pid, fd)
		return
	}
	p.recordSendDest(pid, fd, addr, addrLen)
}

// handleSendmsg records sendmsg(fd, msg, flags) by its msg_name.
func (p *ptraceContext) handleSendmsg(pid, fd int, msg uintptr) {
	hdr := make([]byte, msghdrNamelenOff+4)
	if n, err := readTracee(pid, msg, hdr); err != nil || n != len(hdr) {
		log.Debugf("(tracing) sendmsg msghdr unreadable (%d bytes, %v)", n, err)
		p.recordSend(pid, UnobservedConnection(sendSyscall, fd))
		return
	}
	name, nameLen := decodeMsgName(hdr)
	if name == 0 || nameLen == 0 {
		p.recordConnectedSend(pid, fd)
		return
	}
	p.recordSendDest(pid, fd, name, nameLen)
}

// handleSendmmsg records sendmmsg(fd, msgvec, vlen, flags): every message's
// msg_name, read in one pass over the vector.
func (p *ptraceContext) handleSendmmsg(pid, fd int, vec, vlen uintptr) {
	// The kernel reads vlen as an unsigned int and clamps it to UIO_MAXIOV.
	// Clamped in that domain, a register with high bits set cannot turn
	// into a negative count that records nothing.
	count := int(min(uint32(vlen), uioMaxIOV)) //nolint:gosec // vlen's low 32 bits, as the kernel reads them
	if count == 0 {
		return
	}
	buf := make([]byte, count*mmsghdrLen)
	n, err := readTracee(pid, vec, buf)
	if err != nil {
		n = 0
	}
	read := n / mmsghdrLen
	toPeer := false
	for i := range read {
		name, nameLen := decodeMsgName(buf[i*mmsghdrLen:])
		if name == 0 || nameLen == 0 {
			toPeer = true
			continue
		}
		p.recordSendDest(pid, fd, name, nameLen)
	}
	if toPeer {
		// One socket has one peer: resolved once for the whole vector.
		p.recordConnectedSend(pid, fd)
	}
	if read < count {
		// The kernel may send the messages it can read and stop at the
		// first it cannot; the tracer cannot tell which, so the rest is
		// counted as unobservable.
		log.Debugf("(tracing) sendmmsg vector read %d of %d messages (%v)", read, count, err)
		p.recordSend(pid, UnobservedConnection(sendSyscall, fd))
	}
}

// decodeMsgName reads msg_name and msg_namelen from the head of a msghdr,
// clamping the length the way the kernel does.
func decodeMsgName(hdr []byte) (uintptr, uintptr) {
	var name uintptr
	if ptrSize == 8 {
		name = uintptr(binary.LittleEndian.Uint64(hdr)) //nolint:gosec // a 64-bit pointer on a 64-bit tracer
	} else {
		name = uintptr(binary.LittleEndian.Uint32(hdr))
	}
	nameLen := uintptr(binary.LittleEndian.Uint32(hdr[msghdrNamelenOff:]))
	return name, min(nameLen, sockaddrStorageLen)
}

// recordSendDest reads one destination sockaddr and records the send to it.
func (p *ptraceContext) recordSendDest(pid, fd int, addr, addrLen uintptr) {
	conn, err := p.parseSockaddr(pid, addr, addrLen, sendSyscall)
	if err != nil {
		log.Debugf("(tracing) send destination unreadable: %v", err)
		p.recordSend(pid, UnobservedConnection(sendSyscall, fd))
		return
	}
	conn.FD = fd
	p.recordSend(pid, *conn)
}

// recordConnectedSend records a send that named no destination, so went to
// the socket's peer. The sender's own connect() to that peer is already its
// record. A peer connected by another process (the fd was inherited across
// fork, or received over SCM_RIGHTS) is the sender's egress too, and is
// recorded on the sender once per destination (#15457). A socket proven to
// have no IP peer (not connected, a local family, not a socket, not open)
// adds nothing: the kernel sends nowhere off the host. A peer the tracer
// could not determine at all is recorded as UnobservedConnection, egress
// nobody could name, never as no egress.
func (p *ptraceContext) recordConnectedSend(pid, fd int) {
	conn, res := p.socketPeer(pid, fd)
	switch res {
	case peerNone:
		return
	case peerUnknown:
		p.recordSend(pid, UnobservedConnection(sendSyscall, fd))
		return
	}
	if p.connectedBy(p.getProcInfo(pid), &conn) {
		return
	}
	p.recordSend(pid, conn)
}

// peerResult is what resolving a socket's peer established.
type peerResult int

const (
	// peerUnknown: neither pidfd_getfd nor /proc could say where the
	// socket sends.
	peerUnknown peerResult = iota
	// peerNone: proven to send nowhere off the host (unconnected, AF_UNIX,
	// netlink, not a socket, or not an open descriptor). AF_PACKET is not
	// among them: it writes frames straight to a NIC.
	peerNone
	// peerIP: the socket's IPv4 or IPv6 peer.
	peerIP
)

// socketPeer reads the IP peer of descriptor fd in pid's descriptor table.
// The fast path copies the socket into the tracer and asks getpeername
// (peerByPidfd). Where that is refused, as it is in a container whose seccomp
// profile admits pidfd_getfd only with CAP_SYS_PTRACE (Docker's default), the
// peer is read from /proc instead (peerFromProc).
//
// Either way the descriptor is read after the syscall stop, while another
// thread sharing the table may close and reuse the number before the kernel
// runs the send: the resolved socket can be one the send never uses. That
// window is the ptrace backend's for every descriptor it names (the eBPF
// backend reads the kernel's own socket), and it is not closed here.
func (p *ptraceContext) socketPeer(pid, fd int) (NetworkConnection, peerResult) {
	conn, res, copied := p.peerByPidfd(pid, fd)
	if copied {
		return conn, res
	}
	return peerFromProc(pid, fd)
}

// peerByPidfd copies fd out of pid's table with pidfd_getfd (PTRACE_MODE_ATTACH,
// which the tracer holds) and names its peer with getpeername. copied reports
// whether the socket was copied at all; when it was not, the caller may try
// another way. The pidfd names the sending thread itself (PIDFD_THREAD, Linux
// 6.9), whose descriptor table is the one the send used even when its leader
// has exited or it was cloned without CLONE_FILES. A kernel without
// PIDFD_THREAD refuses the flag. The thread group's pidfd then reads the
// leader's table, which is the sender's only when kcmp proves the two share
// it: a thread cloned without CLONE_FILES, or one that unshared it, can hold
// another socket at the same number, and its peer would be recorded as the
// sender's.
func (p *ptraceContext) peerByPidfd(pid, fd int) (conn NetworkConnection, res peerResult, copied bool) {
	tgid := pid
	if g, found := p.threadGroup[pid]; found && g > 0 {
		tgid = g
	}
	pidfd, err := unix.PidfdOpen(pid, pidfdThread)
	if err != nil && (tgid == pid || sameFDTable(pid, tgid)) {
		pidfd, err = unix.PidfdOpen(tgid, 0)
	}
	if err != nil {
		log.Debugf("(tracing) connected send: pidfd_open(%d): %v", pid, err)
		return NetworkConnection{}, peerUnknown, false
	}
	defer func() { _ = unix.Close(pidfd) }()
	local, err := pidfdGetfd(pidfd, fd, 0)
	if err != nil {
		log.Debugf("(tracing) connected send: pidfd_getfd(%d, %d): %v", pid, fd, err)
		return NetworkConnection{}, peerUnknown, false
	}
	defer func() { _ = unix.Close(local) }()
	sa, err := unix.Getpeername(local)
	switch {
	case errors.Is(err, unix.ENOTCONN), errors.Is(err, unix.ENOTSOCK):
		return NetworkConnection{}, peerNone, true
	case err != nil:
		log.Debugf("(tracing) connected send: getpeername on fd %d of %d: %v", fd, pid, err)
		return NetworkConnection{}, peerUnknown, true
	}
	conn, res = peerFromSockaddr(sa, fd)
	return conn, res, true
}

// peerFromSockaddr classifies the peer getpeername named. Only AF_UNIX and
// netlink are local. AF_PACKET writes raw frames to a NIC, so a link-layer
// peer (getpeername refuses one with EOPNOTSUPP today, but the
// classification must not depend on that) is unknown, as is any family this
// decoder does not name (AF_VSOCK, AF_TIPC, ...): neither is proven local.
func peerFromSockaddr(sa unix.Sockaddr, fd int) (NetworkConnection, peerResult) {
	conn := NetworkConnection{Syscall: sendSyscall, FD: fd, Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		conn.Family, conn.Address, conn.Port = FamilyIPv4, net.IP(a.Addr[:]).String(), a.Port
	case *unix.SockaddrInet6:
		conn.Family, conn.Address, conn.Port = FamilyIPv6, net.IP(a.Addr[:]).String(), a.Port
	case *unix.SockaddrUnix, *unix.SockaddrNetlink:
		return NetworkConnection{}, peerNone
	default:
		return NetworkConnection{}, peerUnknown
	}
	return conn, peerIP
}

// procSockTable is one /proc/<pid>/net table and the column its rows carry
// the socket inode in. family is the IP family of an inet table's
// rem_address; a local table (unix, netlink) has none, and a socket
// found there has no IP peer.
type procSockTable struct {
	name     string
	family   string
	inodeCol int
}

// procSockTables are every /proc/<pid>/net table peerFromProc reads: the
// inet tables first, whose rows are sl, local, rem, st, tx:rx, tr:when,
// retrnsmt, uid, timeout, inode (inet_diag's text form), then the local ones.
// packet is deliberately absent: an AF_PACKET send writes raw frames to a
// NIC, off-host egress outside every IP table, so its socket is found in no
// table here and is recorded as unobservable, never as local.
var procSockTables = []procSockTable{
	{"tcp", FamilyIPv4, 9}, {"udp", FamilyIPv4, 9}, {"udplite", FamilyIPv4, 9}, {"raw", FamilyIPv4, 9}, {"icmp", FamilyIPv4, 9},
	{"tcp6", FamilyIPv6, 9}, {"udp6", FamilyIPv6, 9}, {"udplite6", FamilyIPv6, 9}, {"raw6", FamilyIPv6, 9}, {"icmp6", FamilyIPv6, 9},
	{"unix", "", 6}, {"netlink", "", 9},
}

// peerFromProc names fd's peer without copying the socket: /proc/<pid>/fd/<fd>
// gives the socket's inode, and the tables of pid's own network namespace
// (/proc/<pid>/net/..., never the tracer's /proc/self/net) list that inode.
// /proc/<tid> is the task's own descriptor table and namespace, so a thread
// that unshared its table is read as itself. The inode is matched exactly,
// in its table's inode column. An inet row with an all-zero rem_address has
// no peer; a socket in no table is of a family no table lists (SCTP,
// AF_VSOCK, ...), and its peer is unknown, never guessed.
func peerFromProc(pid, fd int) (NetworkConnection, peerResult) {
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	if errors.Is(err, fs.ErrNotExist) {
		return NetworkConnection{}, peerNone // not an open descriptor: the send fails with EBADF
	}
	if err != nil {
		log.Debugf("(tracing) connected send: fd %d of %d unreadable: %v", fd, pid, err)
		return NetworkConnection{}, peerUnknown
	}
	inode, isSocket := strings.CutPrefix(link, "socket:[")
	inode, closed := strings.CutSuffix(inode, "]")
	if !isSocket || !closed {
		return NetworkConnection{}, peerNone // not a socket: the send fails with ENOTSOCK
	}
	return peerFromTablesRereading(func(name string) ([]byte, error) {
		return os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", pid, name)) //nolint:gosec // G304: a tracee's /proc net table
	}, inode, fd)
}

// procTableReads is how many times peerFromTablesRereading reads the tables
// before it takes a socket found in none of them as unknown.
const procTableReads = 8

// peerFromTablesRereading is peerFromTables, read again when the socket was in
// no table. A /proc/net table is no snapshot: each read() returns about a
// page, and the next one restarts the walk by row count, so a socket that
// closes in an earlier bucket between two reads shifts every later row back
// one and the row at the seam is never returned. On a host with UDP sockets
// opening and closing, a socket that is in the table can read as in no table,
// and its send was recorded as unobservable. A socket of a family no table
// lists is in none on every read, so it is still unknown, after the last.
func peerFromTablesRereading(read func(name string) ([]byte, error), inode string, fd int) (NetworkConnection, peerResult) {
	for i := 1; ; i++ {
		conn, res := peerFromTables(read, inode, fd)
		if res != peerUnknown || i == procTableReads {
			return conn, res
		}
	}
}

// peerFromTables classifies socket inode by the procSockTables row that lists
// it, reading each table through read. A socket in no table, AF_PACKET's
// among them, is unknown: never local, never a guessed peer.
func peerFromTables(read func(name string) ([]byte, error), inode string, fd int) (NetworkConnection, peerResult) {
	for _, table := range procSockTables {
		data, err := read(table.name)
		if err != nil {
			continue
		}
		row := procSockRow(data, inode, table.inodeCol)
		if row == nil {
			continue
		}
		if table.family == "" {
			return NetworkConnection{}, peerNone
		}
		addr, port, ok := procNetRemote(row[2])
		if !ok {
			return NetworkConnection{}, peerUnknown
		}
		if port == 0 && addr.IsUnspecified() {
			return NetworkConnection{}, peerNone
		}
		return NetworkConnection{
			Syscall:   sendSyscall,
			Family:    table.family,
			Address:   addr.String(),
			Port:      port,
			FD:        fd,
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		}, peerIP
	}
	return NetworkConnection{}, peerUnknown
}

// procSockRow returns the fields of the row of a /proc/net table whose
// column col is exactly inode, or nil.
func procSockRow(table []byte, inode string, col int) []string {
	for _, line := range strings.Split(string(table), "\n") {
		f := strings.Fields(line)
		if len(f) > col && len(f) > 2 && f[col] == inode {
			return f
		}
	}
	return nil
}

// procNetRemote decodes an inet table's rem_address. The kernel prints each
// 32-bit word of the address in host byte order, and the port in hex.
func procNetRemote(rem string) (net.IP, int, bool) {
	hostHex, portHex, ok := strings.Cut(rem, ":")
	host, herr := hex.DecodeString(hostHex)
	port, perr := hex.DecodeString(portHex)
	if !ok || herr != nil || perr != nil || (len(host) != 4 && len(host) != 16) || len(port) != 2 {
		return nil, 0, false
	}
	ip := make(net.IP, len(host))
	for w := 0; w < len(host); w += 4 {
		binary.NativeEndian.PutUint32(ip[w:], binary.BigEndian.Uint32(host[w:]))
	}
	return ip, int(binary.BigEndian.Uint16(port)), true
}

// sameFDTable reports whether kcmp(KCMP_FILES) proves tasks a and b share one
// descriptor table. An error (no kcmp, no permission, a task gone) proves
// nothing, so it is false. sharesFDTable answers the opposite question,
// whether they might share it, and takes a thread group as a yes.
func sameFDTable(a, b int) bool {
	const kcmpFiles = 2
	r, _, e := unix.Syscall6(unix.SYS_KCMP, uintptr(a), uintptr(b), kcmpFiles, 0, 0, 0)
	return e == 0 && r == 0
}

// noteConnectDest records that procInfo's connect() named conn's destination.
func (p *ptraceContext) noteConnectDest(procInfo *ProcessInfo, conn *NetworkConnection) {
	if p.connectDests == nil {
		p.connectDests = make(map[sendSeenKey]struct{})
	}
	p.connectDests[sendSeenKey{proc: procInfo, dest: sendDestKey(conn)}] = struct{}{}
}

// connectedBy reports whether procInfo's own connect() named conn's
// destination, so that connect() row is already the send's record.
func (p *ptraceContext) connectedBy(procInfo *ProcessInfo, conn *NetworkConnection) bool {
	_, ok := p.connectDests[sendSeenKey{proc: procInfo, dest: sendDestKey(conn)}]
	return ok
}

// recordSend files one send on pid's process record, once per destination:
// a sendmmsg loop or a resolver retrying would otherwise add a row per
// datagram. A DNS destination is also a DNSLookup, recorded with its row.
func (p *ptraceContext) recordSend(pid int, conn NetworkConnection) {
	procInfo := p.getProcInfo(pid)
	p.ensureNetwork(procInfo)
	key := sendSeenKey{proc: procInfo, dest: sendDestKey(&conn)}
	if _, dup := p.sendSeen[key]; dup {
		return
	}
	if p.sendSeen == nil {
		p.sendSeen = make(map[sendSeenKey]struct{})
	}
	p.sendSeen[key] = struct{}{}
	procInfo.Network.Connections = append(procInfo.Network.Connections, conn)
	if isDNSDestination(conn) {
		procInfo.Network.DNSLookups = append(procInfo.Network.DNSLookups, DNSLookup{
			ServerAddress: conn.Address,
			ServerPort:    conn.Port,
		})
	}
}

// readTracee reads len(dst) bytes at addr in pid's memory, returning how many
// it read: a read crossing into an unmapped page stops short.
func readTracee(pid int, addr uintptr, dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	local := []unix.Iovec{{Base: &dst[0], Len: getNativeUint(len(dst))}}
	remote := []unix.RemoteIovec{{Base: addr, Len: len(dst)}}
	n, err := unix.ProcessVMReadv(pid, local, remote, 0)
	if err != nil {
		return 0, fmt.Errorf("ProcessVMReadv: %w", err)
	}
	return n, nil
}
