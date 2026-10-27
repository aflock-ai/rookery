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

// The darwin connection-table parser and peer decision
// (docs/design/cilockd/macos.md §2.2, §2.3). This file has no build tag so
// its tests run on every host; peer_darwin.go does the sysctl reads.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
)

// Record kinds and sizes of net.inet.tcp.pcblist_n (xnu bsd/sys/socketvar.h,
// bsd/netinet/in_pcb.h, bsd/netinet/tcp_var.h; private SPI, #pragma pack(4)).
// The offsets were measured, macos.md §2.3.
const (
	xsoSocket = 0x01
	xsoRcvbuf = 0x02
	xsoSndbuf = 0x04
	xsoStats  = 0x08
	xsoInpcb  = 0x10
	xsoTcpcb  = 0x20

	xinpgenLen  = 24 // xig_len, xig_count, xig_gen, xig_sogen
	xinpcbNRead = 80 // through the local address
	xsocketNEnd = 84 // through so_gencnt
	xtcpcbNRead = 40 // through t_state

	inpIPv4       = 0x1
	inpIPv6       = 0x2
	inpV4MappedV6 = 0x4 // INP_V4MAPPEDV6; tolerated, read as an IPv6 address

	tcpsEstablished = 4  // TCPS_ESTABLISHED, bsd/netinet/tcp_fsm.h
	tcpsMax         = 10 // TCPS_TIME_WAIT, the last state

	darwinAFInet  = 2
	darwinAFInet6 = 30

	pcblistSource = "pcblist_n"

	// goosDarwin is runtime.GOOS and Caller.OS on macOS.
	goosDarwin = "darwin"
	// goosWindows is runtime.GOOS and Caller.OS on Windows.
	goosWindows = "windows"
)

// soUIDOffset is so_uid's offset in xsocket_n. It is a variable only so the
// self-test's negative control can shift it.
var soUIDOffset = 64

// pcbRow is one TCP PCB. local and remote are the PCB's own ends. flow marks
// a userland flow record (so_gencnt or xso_so zero): get_pcblist_n appends
// those in the same shape with so_uid 0, and one must never be read as root
// (cilockd.md §3.2 step 4).
type pcbRow struct {
	local, remote netip.AddrPort
	state         uint32
	uid           uint32
	lastPID       int32
	gencnt, so    uint64
	flow          bool
}

// pcbParts collects one PCB's records between two xinpcb_n records.
type pcbParts struct{ in, so, tcb []byte }

// parsePcblistN reads the whole sysctl reply. Any surprise fails the read:
// a row is never skipped, because a skipped row could be the second one that
// makes a lookup ambiguous. A record kind it does not know is skipped by its
// length, because appending a kind is how xnu extends the stream.
func parsePcblistN(b []byte) ([]pcbRow, error) {
	end, err := pcblistBounds(b)
	if err != nil {
		return nil, err
	}
	w := pcbWalk{}
	for off := xinpgenLen; off < end; {
		n, kind, err := pcbRecord(b, off, end)
		if err != nil {
			return nil, err
		}
		if err := w.take(kind, b[off:off+n], off); err != nil {
			return nil, err
		}
		off += (n + 7) &^ 7
	}
	if err := w.flush(); err != nil {
		return nil, err
	}
	return w.rows, nil
}

// pcblistBounds checks the xinpgen header and trailer and returns where the
// records end.
func pcblistBounds(b []byte) (int, error) {
	le := binary.LittleEndian
	if len(b) < 2*xinpgenLen || le.Uint32(b) != xinpgenLen {
		return 0, fmt.Errorf("pcblist_n: no xinpgen header in %d bytes", len(b))
	}
	end := len(b) - xinpgenLen
	if le.Uint32(b[end:]) != xinpgenLen {
		return 0, fmt.Errorf("pcblist_n: no xinpgen trailer")
	}
	return end, nil
}

// pcbRecord reads the (len, kind) header at off and refuses a record that is
// shorter than its own header or, rounded to 8 bytes, runs past end.
func pcbRecord(b []byte, off, end int) (int, uint32, error) {
	if end-off < 8 {
		return 0, 0, fmt.Errorf("pcblist_n: %d stray bytes at %d", end-off, off)
	}
	le := binary.LittleEndian
	n, kind := int(le.Uint32(b[off:])), le.Uint32(b[off+4:])
	if n < 8 || (n+7)&^7 > end-off {
		return 0, 0, fmt.Errorf("pcblist_n: record of length %d at %d overruns the stream", n, off)
	}
	return n, kind, nil
}

// pcbWalk groups records into PCBs: each xinpcb_n opens one, and the
// records up to the next belong to it.
type pcbWalk struct {
	rows []pcbRow
	cur  *pcbParts
}

func (w *pcbWalk) take(kind uint32, r []byte, off int) error {
	switch kind {
	case xsoInpcb:
		if err := w.flush(); err != nil {
			return err
		}
		w.cur = &pcbParts{in: r}
	case xsoSocket, xsoTcpcb, xsoRcvbuf, xsoSndbuf, xsoStats:
		if w.cur == nil {
			return fmt.Errorf("pcblist_n: kind %#x at %d before any xinpcb_n", kind, off)
		}
		return w.cur.add(kind, r)
	}
	return nil
}

func (w *pcbWalk) flush() error {
	if w.cur == nil {
		return nil
	}
	r, err := w.cur.row()
	if err != nil {
		return err
	}
	w.rows, w.cur = append(w.rows, r), nil
	return nil
}

func (p *pcbParts) add(kind uint32, r []byte) error {
	slot := map[uint32]*[]byte{xsoSocket: &p.so, xsoTcpcb: &p.tcb}[kind]
	if slot == nil {
		return nil // buffers and stats: present, not read
	}
	if *slot != nil {
		return fmt.Errorf("pcblist_n: two records of kind %#x in one PCB", kind)
	}
	*slot = r
	return nil
}

func (p *pcbParts) row() (pcbRow, error) {
	if p.so == nil || p.tcb == nil {
		return pcbRow{}, fmt.Errorf("pcblist_n: a PCB without its xsocket_n or xtcpcb_n")
	}
	if len(p.in) < xinpcbNRead || len(p.so) < xsocketNEnd || len(p.tcb) < xtcpcbNRead {
		return pcbRow{}, fmt.Errorf("pcblist_n: records of %d, %d, %d bytes are shorter than the fields read", len(p.in), len(p.so), len(p.tcb))
	}
	le := binary.LittleEndian
	r := pcbRow{
		state:   le.Uint32(p.tcb[36:]),
		uid:     le.Uint32(p.so[soUIDOffset:]),
		lastPID: int32(le.Uint32(p.so[68:])), //nolint:gosec // pid_t is a signed 32-bit field
		gencnt:  le.Uint64(p.so[76:]),
		so:      le.Uint64(p.so[8:]),
	}
	r.flow = r.gencnt == 0 || r.so == 0
	if err := p.checkSocket(r); err != nil {
		return pcbRow{}, err
	}
	local, remote, err := p.ends()
	if err != nil {
		return pcbRow{}, err
	}
	r.local, r.remote = local, remote
	return r, nil
}

// checkSocket holds the socket record to the TCP table: protocol TCP, a
// known family on a real socket, and a TCP state that exists.
func (p *pcbParts) checkSocket(r pcbRow) error {
	le := binary.LittleEndian
	proto, family := le.Uint32(p.so[36:]), le.Uint32(p.so[40:])
	switch {
	case proto != ipprotoTCP:
		return fmt.Errorf("pcblist_n: xso_protocol %d in the TCP table", proto)
	case !r.flow && family != darwinAFInet && family != darwinAFInet6:
		return fmt.Errorf("pcblist_n: xso_family %d", family)
	case r.state > tcpsMax:
		return fmt.Errorf("pcblist_n: t_state %d", r.state)
	}
	return nil
}

// ends reads the PCB's local and foreign address and port.
func (p *pcbParts) ends() (local, remote netip.AddrPort, err error) {
	vflag := p.in[44]
	if vflag&^(inpIPv4|inpIPv6|inpV4MappedV6) != 0 || vflag&(inpIPv4|inpIPv6) == 0 {
		return local, remote, fmt.Errorf("pcblist_n: inp_vflag %#x", vflag)
	}
	faddr, err := pcbAddr(p.in[48:64], vflag)
	if err != nil {
		return local, remote, err
	}
	laddr, err := pcbAddr(p.in[64:80], vflag)
	if err != nil {
		return local, remote, err
	}
	return netip.AddrPortFrom(laddr, binary.BigEndian.Uint16(p.in[18:])), netip.AddrPortFrom(faddr, binary.BigEndian.Uint16(p.in[16:])), nil
}

// pcbAddr reads one inp_dependfaddr/inp_dependladdr union. An IPv4-only PCB
// stores in_addr_4in6: twelve zero bytes, then the address.
func pcbAddr(b []byte, vflag byte) (netip.Addr, error) {
	if vflag&inpIPv6 == 0 {
		for _, c := range b[:12] {
			if c != 0 {
				return netip.Addr{}, fmt.Errorf("pcblist_n: IPv4 address with non-zero padding")
			}
		}
		return netip.AddrFrom4([4]byte(b[12:16])), nil
	}
	return netip.AddrFrom16([16]byte(b[:16])), nil
}

// darwinPeer is what the darwin connection table says about the socket at
// the far end of an accepted loopback connection. It is produced only by
// resolveDarwinPeer, so a value of this type passed every check there.
type darwinPeer struct {
	UID     uint32
	LastPID int32
	Gencnt  uint64
}

// caller renders a darwin answer in the OS-neutral form. Cookie is
// so_gencnt, the generation a later re-verification pins (cilockd.md §3.2).
func (dp darwinPeer) caller(username string) Caller {
	return Caller{
		OS:         goosDarwin,
		UID:        strconv.FormatUint(uint64(dp.UID), 10),
		Username:   username,
		VerifiedBy: pcblistSource,
		Cookie:     strconv.FormatUint(dp.Gencnt, 10),
	}
}

// resolveDarwinPeer is the decision of macos.md §2.2. before is the first
// read of pcblist_n, kinfoUID returns the effective uid kern.proc.pid reports
// for a pid, and reread reads pcblist_n again after it. It names a uid only
// when one ESTABLISHED PCB holds the peer's end of our tuple in both reads,
// as the same socket generation, and kern.proc agrees on the uid of the
// socket's last user.
func resolveDarwinPeer(local, remote netip.AddrPort, before []pcbRow, kinfoUID func(int32) (uint32, error), reread func() ([]pcbRow, error)) (darwinPeer, error) {
	local, remote = unmap(local), unmap(remote)
	if !local.Addr().IsLoopback() || !remote.Addr().IsLoopback() {
		return darwinPeer{}, peerErr(reasonNotLoopback, "local %s remote %s", local, remote)
	}
	p, err := onlyPeerPCB(local, remote, before)
	if err != nil {
		if peerHidden(local, remote, before) {
			return darwinPeer{}, peerErr(reasonTableRestricted, "pcblist_n shows our end %s->%s ESTABLISHED but no row for the peer's; this kernel hides other processes' PCBs from this reader", local, remote)
		}
		return darwinPeer{}, err
	}
	if p.lastPID <= 0 {
		return darwinPeer{}, peerErr(reasonLookupError, "peer PCB names no last pid")
	}
	kuid, err := kinfoUID(p.lastPID)
	if err != nil {
		return darwinPeer{}, peerErr(reasonLookupError, "kern.proc.pid %d: %v", p.lastPID, err)
	}
	if kuid != p.uid {
		return darwinPeer{}, peerErr(reasonSourcesDisagree, "so_uid %d but kern.proc names uid %d for pid %d", p.uid, kuid, p.lastPID)
	}
	after, err := reread()
	if err != nil {
		return darwinPeer{}, peerErr(reasonLookupError, "second pcblist_n read: %v", err)
	}
	q, err := onlyPeerPCB(local, remote, after)
	if err != nil {
		return darwinPeer{}, err
	}
	// Every field the first read decided on must be unchanged, so_last_pid
	// above all: a descriptor handed to another process after the kern.proc
	// check keeps its socket, generation and so_uid, and moves only that.
	if q != p {
		return darwinPeer{}, peerErr(reasonSourcesDisagree, "the two reads disagree on the PCB for %s->%s: %+v then %+v", remote, local, p, q)
	}
	return darwinPeer{UID: p.uid, LastPID: p.lastPID, Gencnt: p.gencnt}, nil
}

// onlyPeerPCB returns the one ESTABLISHED PCB for the peer's end of our
// tuple, in any state counted: none is a lookup error, two are ambiguous.
func onlyPeerPCB(local, remote netip.AddrPort, rows []pcbRow) (pcbRow, error) {
	var match []pcbRow
	for _, r := range rows {
		if unmap(r.local) == remote && unmap(r.remote) == local {
			match = append(match, r)
		}
	}
	switch {
	case len(match) == 0:
		return pcbRow{}, peerErr(reasonLookupError, "no pcblist_n row for %s->%s", remote, local)
	case len(match) > 1:
		return pcbRow{}, peerErr(reasonPeerAmbiguous, "%d pcblist_n rows for %s->%s", len(match), remote, local)
	case match[0].flow:
		return pcbRow{}, peerErr(reasonLookupError, "the row for %s->%s is a userland flow record", remote, local)
	case match[0].state != tcpsEstablished:
		return pcbRow{}, peerErr(reasonPeerNotEstablished, "pcblist_n state %d", match[0].state)
	}
	return match[0], nil
}

// peerHidden reports whether rows hold no record at all for the peer's end of
// the tuple while holding our own end as one real, ESTABLISHED socket. While
// ours is ESTABLISHED the kernel holds the peer's PCB too (a reset peer drops
// ours out of ESTABLISHED), so such a table is filtered, not racing. Only the
// first read is judged this way: a peer seen on that read proves this reader
// is shown it.
func peerHidden(local, remote netip.AddrPort, rows []pcbRow) bool {
	ours := 0
	for _, r := range rows {
		l, f := unmap(r.local), unmap(r.remote)
		switch {
		case l == remote && f == local:
			return false
		case l == local && f == remote:
			if r.flow || r.state != tcpsEstablished {
				return false
			}
			ours++
		}
	}
	return ours == 1
}
