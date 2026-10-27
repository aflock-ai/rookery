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

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
)

// kernelPeer is what the Linux connection table says about the socket at the
// far end of an accepted loopback connection (cilockd.md §3.1 step 6). Every
// field is Observed. It is produced only by resolvePeer, so a value of this
// type always passed every check there; Caller is its OS-neutral form.
type kernelPeer struct {
	UID    uint32
	Inode  uint32
	Cookie uint64
}

// PeerError is a lookup that produced no identity. Reason is the audit code
// of §3.3; it is never a uid and never a partial answer.
type PeerError struct{ Reason, Detail string }

func (e *PeerError) Error() string { return "cilockd peer lookup: " + e.Reason + ": " + e.Detail }

const (
	reasonNotLoopback        = "not-loopback"
	reasonSelfNotEstablished = "self-not-established"
	reasonLookupError        = "lookup-error"
	reasonPeerNotEstablished = "peer-not-established"
	reasonPeerAmbiguous      = "peer-ambiguous"
	reasonSourcesDisagree    = "sources-disagree"
	reasonOverflowUID        = "overflowuid"
	// reasonTableRestricted: the darwin table shows this reader its own end
	// of the connection but not the peer's, which the kernel must hold while
	// ours is ESTABLISHED. macOS 27 filters pcblist_n to the caller's own
	// PCBs for a reader without Apple's private network-statistics
	// entitlement (macos.md §2.2 step 5).
	reasonTableRestricted = "table-restricted"
)

func peerErr(reason, format string, a ...any) *PeerError {
	return &PeerError{Reason: reason, Detail: fmt.Sprintf(format, a...)}
}

const (
	tcpEstablished = 1          // TCP_ESTABLISHED, include/net/tcp_states.h
	afInet         = 2          // AF_INET on Linux
	afInet6        = 10         // AF_INET6 on Linux
	noCookie       = ^uint64(0) // INET_DIAG_NOCOOKIE
	// The kernel's compiled-in overflowuid and the all-ones invalid uid are
	// refused even when /proc/sys/kernel/overflowuid names something else.
	staticOverflowUID = 65534
	invalidUID        = ^uint32(0)
)

// diagRow is one decoded inet_diag_msg. src and dst are the target socket's
// own local and remote ends.
type diagRow struct {
	family, state uint8
	src, dst      netip.AddrPort
	uid, inode    uint32
	cookie        uint64
}

// procRow is one row of /proc/net/tcp or /proc/net/tcp6.
type procRow struct {
	local, remote netip.AddrPort
	state         uint8
	uid, inode    uint32
}

func unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// resolvePeer is the decision: given our connection's ends, the inet_diag
// reply for the peer and every procfs row, it returns an identity only when
// every field it reads agrees. v4-mapped addresses compare equal to their
// IPv4 form, so a dual-stack client is served (§3.1 step 4).
func resolvePeer(local, remote netip.AddrPort, d diagRow, rows []procRow, overflowUID uint32) (kernelPeer, error) {
	local, remote = unmap(local), unmap(remote)
	if !local.Addr().IsLoopback() || !remote.Addr().IsLoopback() {
		return kernelPeer{}, peerErr(reasonNotLoopback, "local %s remote %s", local, remote)
	}
	if err := checkDiag(local, remote, d); err != nil {
		return kernelPeer{}, err
	}
	p, err := onlyProcRow(local, remote, rows)
	if err != nil {
		return kernelPeer{}, err
	}
	if p.uid != d.uid || p.inode != d.inode {
		return kernelPeer{}, peerErr(reasonSourcesDisagree, "inet_diag and procfs name different sockets")
	}
	if d.uid == overflowUID || d.uid == staticOverflowUID || d.uid == invalidUID {
		return kernelPeer{}, peerErr(reasonOverflowUID, "peer uid is unmapped in this user namespace")
	}
	return kernelPeer{UID: d.uid, Inode: d.inode, Cookie: d.cookie}, nil
}

// checkDiag holds the inet_diag row to our tuple, a known family, the
// ESTABLISHED state and a real inode and cookie. local and remote are unmapped.
func checkDiag(local, remote netip.AddrPort, d diagRow) error {
	switch {
	case d.family != afInet && d.family != afInet6:
		return peerErr(reasonLookupError, "inet_diag family %d", d.family)
	case unmap(d.src) != remote || unmap(d.dst) != local:
		return peerErr(reasonLookupError, "inet_diag answered for %s->%s", d.src, d.dst)
	case d.state != tcpEstablished:
		return peerErr(reasonPeerNotEstablished, "inet_diag state %d", d.state)
	case d.inode == 0 || d.cookie == 0 || d.cookie == noCookie:
		return peerErr(reasonLookupError, "inet_diag row has no inode or cookie")
	}
	return nil
}

// onlyProcRow returns the one procfs row that can be the peer's end of our
// tuple, refusing unless it is ESTABLISHED. None is a lookup error; two
// distinct rows that own a socket are ambiguous.
//
// /proc/net/tcp is not a snapshot. Read in pieces while sockets churn, it
// repeats rows: on a loaded host about 170 tuples a read came back more than
// once (16,955 over 102 reads), and a reused port leaves TIME_WAIT and
// FIN_WAIT rows beside the live one. A row identical in every field to one
// already seen is that row again, and a row with no inode owns no socket, so
// neither can be a second peer; counting them refused real callers and failed
// the self-test. Every row still matches the tuple exactly, and the row kept
// must then agree with inet_diag on uid and inode (resolvePeer).
func onlyProcRow(local, remote netip.AddrPort, rows []procRow) (procRow, error) {
	var match, owned []procRow
	for _, r := range rows {
		if unmap(r.local) != remote || unmap(r.remote) != local || slices.Contains(match, r) {
			continue
		}
		match = append(match, r)
		if r.inode != 0 {
			owned = append(owned, r)
		}
	}
	switch {
	case len(match) == 0:
		return procRow{}, peerErr(reasonLookupError, "no /proc/net/tcp{,6} row for %s->%s", remote, local)
	case len(owned) > 1:
		return procRow{}, peerErr(reasonPeerAmbiguous, "%d procfs rows own a socket for %s->%s", len(owned), remote, local)
	case len(owned) == 0:
		return procRow{}, peerErr(reasonPeerNotEstablished, "no procfs row for %s->%s owns a socket (state %d)", remote, local, match[0].state)
	case owned[0].state != tcpEstablished:
		return procRow{}, peerErr(reasonPeerNotEstablished, "procfs state %d", owned[0].state)
	}
	return owned[0], nil
}

// parseProcNetTCP reads /proc/net/tcp or /proc/net/tcp6 (proc_net(5)). A
// line it cannot read whole fails the parse; a row is never skipped, because
// a skipped row could be the second row that makes a lookup ambiguous.
func parseProcNetTCP(b []byte) ([]procRow, error) {
	lines := bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n"))
	h := bytes.Fields(lines[0])
	if len(h) < 4 || string(h[0]) != "sl" || string(h[1]) != "local_address" ||
		(string(h[2]) != "rem_address" && string(h[2]) != "remote_address") || string(h[3]) != "st" {
		return nil, fmt.Errorf("procfs: unexpected header %q", lines[0])
	}
	rows := make([]procRow, 0, len(lines)-1)
	for _, line := range lines[1:] {
		r, err := parseProcRow(line)
		if err != nil {
			return nil, err
		}
		rows = append(rows, r)
	}
	return rows, nil
}

func parseProcRow(line []byte) (procRow, error) {
	f := bytes.Fields(line)
	if len(f) < 10 || !bytes.HasSuffix(f[0], []byte(":")) {
		return procRow{}, fmt.Errorf("procfs: short row %q", line)
	}
	local, err := parseProcAddr(f[1])
	if err != nil {
		return procRow{}, err
	}
	remote, err := parseProcAddr(f[2])
	if err != nil {
		return procRow{}, err
	}
	st, err1 := strconv.ParseUint(string(f[3]), 16, 8)
	uid, err2 := strconv.ParseUint(string(f[7]), 10, 32)
	ino, err3 := strconv.ParseUint(string(f[9]), 10, 32)
	if err1 != nil || err2 != nil || err3 != nil || len(f[3]) != 2 {
		return procRow{}, fmt.Errorf("procfs: bad state, uid or inode in %q", line)
	}
	return procRow{local: local, remote: remote, state: uint8(st), uid: uint32(uid), inode: uint32(ino)}, nil
}

// parseProcAddr reads "ADDR:PORT", where ADDR is 8 or 32 hex digits, each
// 8-digit group a 32-bit word printed in host byte order, and PORT is 4.
func parseProcAddr(s []byte) (netip.AddrPort, error) {
	i := bytes.IndexByte(s, ':')
	if i < 0 || (i != 8 && i != 32) || len(s) != i+5 {
		return netip.AddrPort{}, fmt.Errorf("procfs: bad address %q", s)
	}
	raw := make([]byte, 0, 16)
	for g := 0; g < i; g += 8 {
		w, err := strconv.ParseUint(string(s[g:g+8]), 16, 32)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("procfs: bad address %q", s)
		}
		raw = binary.NativeEndian.AppendUint32(raw, uint32(w))
	}
	port, err := strconv.ParseUint(string(s[i+1:]), 16, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("procfs: bad port %q", s)
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

// Netlink and inet_diag layout (linux/netlink.h, linux/inet_diag.h).
const (
	nlmsgHdrLen      = 16
	nlmsgError       = 2
	sockDiagByFamily = 20
	nlmFRequest      = 1
	diagReqLen       = 56 // inet_diag_req_v2
	diagMsgLen       = 72 // inet_diag_msg
	ipprotoTCP       = 6
)

// diagUIDOffset is idiag_uid's offset in inet_diag_msg. It is a variable only
// so the self-test's negative control can shift it (test 26).
var diagUIDOffset = 64

// encodeDiagRequest builds the exact lookup of §3.1 step 3: NLM_F_REQUEST
// without NLM_F_DUMP, the peer's ends as its own local and remote, every
// state requested so the ESTABLISHED gate is ours and testable, and cookie
// either pinned or INET_DIAG_NOCOOKIE.
func encodeDiagRequest(seq uint32, local, remote netip.AddrPort, cookie uint64) []byte {
	ne := binary.NativeEndian
	b := make([]byte, nlmsgHdrLen+diagReqLen)
	ne.PutUint32(b[0:], nlmsgHdrLen+diagReqLen)
	ne.PutUint16(b[4:], sockDiagByFamily)
	ne.PutUint16(b[6:], nlmFRequest)
	ne.PutUint32(b[8:], seq)
	r := b[nlmsgHdrLen:]
	r[0], r[1] = afInet, ipprotoTCP
	if !remote.Addr().Is4() {
		r[0] = afInet6
	}
	ne.PutUint32(r[4:], ^uint32(0))
	id := r[8:]
	binary.BigEndian.PutUint16(id[0:], remote.Port())
	binary.BigEndian.PutUint16(id[2:], local.Port())
	copy(id[4:20], remote.Addr().AsSlice())
	copy(id[20:36], local.Addr().AsSlice())
	// idiag_cookie is two native words, low first; the split is exact.
	ne.PutUint32(id[40:], uint32(cookie&0xFFFFFFFF)) //nolint:gosec // masked to 32 bits
	ne.PutUint32(id[44:], uint32(cookie>>32))        //nolint:gosec // the high word fits 32 bits
	return b
}

// decodeDiagReply reads the one datagram the kernel answers an exact lookup
// with. It must hold exactly one message, for our sequence number, of type
// SOCK_DIAG_BY_FAMILY; an NLMSG_ERROR (ENOENT for an absent row) is an error.
func decodeDiagReply(b []byte, seq uint32) (diagRow, error) {
	ne := binary.NativeEndian
	if len(b) < nlmsgHdrLen {
		return diagRow{}, peerErr(reasonLookupError, "netlink reply of %d bytes", len(b))
	}
	n := int(ne.Uint32(b[0:]))
	if n < nlmsgHdrLen || n > len(b) || len(b)-n >= 4 || ne.Uint32(b[8:]) != seq {
		return diagRow{}, peerErr(reasonLookupError, "netlink reply is not one message for seq %d", seq)
	}
	p := b[nlmsgHdrLen:n]
	switch ne.Uint16(b[4:]) {
	case nlmsgError:
		if len(p) < 4 {
			return diagRow{}, peerErr(reasonLookupError, "short NLMSG_ERROR")
		}
		return diagRow{}, peerErr(reasonLookupError, "inet_diag errno %d", ^ne.Uint32(p)+1) // error is -errno
	case sockDiagByFamily:
	default:
		return diagRow{}, peerErr(reasonLookupError, "netlink message type %d", ne.Uint16(b[4:]))
	}
	if len(p) < diagMsgLen {
		return diagRow{}, peerErr(reasonLookupError, "inet_diag_msg of %d bytes", len(p))
	}
	d := diagRow{family: p[0], state: p[1]}
	id := p[4:52]
	addrLen := 16
	if d.family == afInet {
		addrLen = 4
		if !bytes.Equal(id[8:20], make([]byte, 12)) || !bytes.Equal(id[24:36], make([]byte, 12)) {
			return diagRow{}, peerErr(reasonLookupError, "AF_INET row with bytes past the address")
		}
	}
	src, _ := netip.AddrFromSlice(id[4 : 4+addrLen])
	dst, _ := netip.AddrFromSlice(id[20 : 20+addrLen])
	d.src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(id[0:]))
	d.dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(id[2:]))
	d.cookie = uint64(ne.Uint32(id[40:])) | uint64(ne.Uint32(id[44:]))<<32
	d.uid = ne.Uint32(p[diagUIDOffset:])
	d.inode = ne.Uint32(p[68:])
	return d, nil
}
