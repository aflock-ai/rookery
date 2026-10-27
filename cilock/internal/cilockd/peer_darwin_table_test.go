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
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

// fakePCB is one TCP PCB as the darwin kernel serializes it into
// net.inet.tcp.pcblist_n. The encoder below writes the same bytes the
// layout in docs/design/cilockd/macos.md §2.3 measured, so every case here
// is a byte stream through the real parser, never a struct handed to the
// decision.
type fakePCB struct {
	local, remote netip.AddrPort // the PCB's own ends
	vflag         byte
	family        uint32
	proto         uint32
	state         uint32
	uid           uint32
	lastPID       int32
	gencnt, so    uint64
}

func goodPeerPCB() fakePCB {
	// The client's PCB for ourLocal <- ourRemote: its local end is our remote.
	return fakePCB{local: ourRemote, remote: ourLocal, vflag: inpIPv4, family: 2, proto: 6,
		state: tcpsEstablished, uid: 501, lastPID: 4242, gencnt: 9001, so: 0x5bd3a079844aaa51}
}

func ourPCB() fakePCB {
	p := goodPeerPCB()
	p.local, p.remote, p.uid, p.lastPID, p.gencnt, p.so = ourLocal, ourRemote, 450, 77, 9000, 0x1deebc7521efc432
	return p
}

func putAddr(dst []byte, a netip.Addr, vflag byte) {
	if vflag == inpIPv4 {
		copy(dst[12:16], a.Unmap().AsSlice()) // in_addr_4in6: 12 zero bytes, then the address
		return
	}
	a16 := a.As16()
	copy(dst[:16], a16[:])
}

func pad8(b []byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

func record(kind uint32, size int) []byte {
	r := make([]byte, size)
	le.PutUint32(r[0:], uint32(size)) //nolint:gosec // test sizes are small
	le.PutUint32(r[4:], kind)
	return r
}

var le = binary.LittleEndian

func encodePCB(p fakePCB) []byte {
	in := record(xsoInpcb, 104)
	binary.BigEndian.PutUint16(in[16:], p.remote.Port())
	binary.BigEndian.PutUint16(in[18:], p.local.Port())
	in[44] = p.vflag
	putAddr(in[48:64], p.remote.Addr(), p.vflag)
	putAddr(in[64:80], p.local.Addr(), p.vflag)
	so := record(xsoSocket, 104)
	le.PutUint64(so[8:], p.so)
	le.PutUint32(so[36:], p.proto)
	le.PutUint32(so[40:], p.family)
	le.PutUint32(so[64:], p.uid)
	le.PutUint32(so[68:], uint32(p.lastPID)) //nolint:gosec // a pid is non-negative in these fixtures
	le.PutUint64(so[76:], p.gencnt)
	tcb := record(xsoTcpcb, 204)
	le.PutUint32(tcb[36:], p.state)
	b := make([]byte, 0, 104+104+32+32+136+208)
	for _, r := range [][]byte{in, so, record(xsoRcvbuf, 32), record(xsoSndbuf, 32), record(xsoStats, 136), tcb} {
		b = append(b, pad8(r)...)
	}
	return b
}

func xinpgen(count uint32, gen uint64) []byte {
	h := make([]byte, xinpgenLen)
	le.PutUint32(h[0:], xinpgenLen)
	le.PutUint32(h[4:], count)
	le.PutUint64(h[8:], gen)
	le.PutUint64(h[16:], gen+1)
	return h
}

func encodeTable(pcbs ...fakePCB) []byte {
	b := xinpgen(uint32(len(pcbs)), 77) //nolint:gosec // test sizes are small
	for _, p := range pcbs {
		b = append(b, encodePCB(p)...)
	}
	return append(b, xinpgen(uint32(len(pcbs)), 77)...) //nolint:gosec // test sizes are small
}

func mustParse(t *testing.T, b []byte) []pcbRow {
	t.Helper()
	rows, err := parsePcblistN(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return rows
}

// TestParsePcblistNReadsTheMeasuredLayout: every field the decision reads
// comes back from the offset macos.md §2.3 names, for an IPv4 PCB, a
// dual-stack client's PCB (family 30, vflag IPv4) and an IPv6 PCB.
func TestParsePcblistNReadsTheMeasuredLayout(t *testing.T) {
	mapped := goodPeerPCB()
	mapped.family = 30
	v6 := goodPeerPCB()
	v6.vflag, v6.family = inpIPv6, 30
	v6.local = netip.MustParseAddrPort("[::1]:50001")
	v6.remote = netip.MustParseAddrPort("[::1]:7717")
	rows := mustParse(t, encodeTable(goodPeerPCB(), mapped, v6))
	if len(rows) != 3 {
		t.Fatalf("got %d rows", len(rows))
	}
	r := rows[0]
	if r.local != ourRemote || r.remote != ourLocal || r.state != tcpsEstablished || r.uid != 501 ||
		r.lastPID != 4242 || r.gencnt != 9001 || r.so != 0x5bd3a079844aaa51 || r.flow {
		t.Fatalf("row 0: %+v", r)
	}
	if rows[1].local != ourRemote || rows[1].uid != 501 {
		t.Fatalf("dual-stack row: %+v", rows[1])
	}
	if rows[2].local != v6.local || rows[2].remote != v6.remote {
		t.Fatalf("ipv6 row: %+v", rows[2])
	}
}

// An unknown record kind is skipped by its length (xnu extends the stream by
// appending), and a userland flow record (so_gencnt and xso_so zero, uid 0)
// is kept and marked, never dropped and never read as root.
func TestParsePcblistNSkipsUnknownKindsAndMarksFlowRecords(t *testing.T) {
	flow := goodPeerPCB()
	flow.so, flow.gencnt, flow.uid, flow.family = 0, 0, 0, 0
	b := encodeTable(goodPeerPCB(), flow)
	// Insert an unknown kind (0x400, 40 bytes) inside the first PCB.
	at := xinpgenLen + 104
	b = append(b[:at:at], append(record(0x400, 40), b[at:]...)...)
	rows := mustParse(t, b)
	if len(rows) != 2 || rows[0].flow || !rows[1].flow {
		t.Fatalf("rows: %+v", rows)
	}
}

// TestParsePcblistNFailsClosed: each malformation of the stream fails the
// whole read. A row is never skipped, because a skipped row could be the
// second one that makes the lookup ambiguous.
func TestParsePcblistNFailsClosed(t *testing.T) {
	good := encodeTable(goodPeerPCB(), ourPCB())
	setU32 := func(off int, v uint32) []byte {
		b := append([]byte(nil), good...)
		le.PutUint32(b[off:], v)
		return b
	}
	pcb := xinpgenLen // first xinpcb_n
	sock := pcb + 104 // its xsocket_n
	tcb := sock + 104 + 32 + 32 + 136
	cases := map[string][]byte{
		"empty":                     nil,
		"header only":               good[:xinpgenLen],
		"header length not 24":      setU32(0, 32),
		"no trailer":                good[:len(good)-xinpgenLen],
		"trailer length not 24":     setU32(len(good)-xinpgenLen, 16),
		"record length zero":        setU32(pcb, 0),
		"record length below 8":     setU32(pcb, 4),
		"record past the end":       setU32(pcb, uint32(len(good))), //nolint:gosec // test size
		"inpcb shorter than read":   setU32(pcb, 72),
		"socket shorter than read":  setU32(sock, 80),
		"tcpcb shorter than read":   setU32(tcb, 36),
		"socket before inpcb":       setU32(pcb+4, xsoSocket),
		"pcb with no socket":        setU32(sock+4, 0x400),
		"pcb with no tcpcb":         setU32(tcb+4, 0x400),
		"two sockets in one pcb":    setU32(tcb+4, xsoSocket),
		"protocol not tcp":          setU32(sock+36, 17),
		"family not inet":           setU32(sock+40, 1),
		"vflag neither v4 nor v6":   setU32(pcb+44, 0),
		"vflag unknown bit":         setU32(pcb+44, inpIPv4|0x40),
		"ipv4 padding not zero":     setU32(pcb+48, 1),
		"tcp state out of range":    setU32(tcb+36, 11),
		"trailing bytes past trail": append(append([]byte(nil), good...), 0, 0, 0, 0, 0, 0, 0, 0),
	}
	for name, b := range cases {
		if _, err := parsePcblistN(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// Every truncation of a good stream fails: a short read never parses as
	// a shorter, valid table.
	for n := 0; n < len(good); n++ {
		if _, err := parsePcblistN(good[:n]); err == nil {
			t.Fatalf("truncated to %d of %d bytes: parsed", n, len(good))
		}
	}
}

func kinfoSays(uid uint32) func(int32) (uint32, error) {
	return func(int32) (uint32, error) { return uid, nil }
}

func again(rows []pcbRow) func() ([]pcbRow, error) {
	return func() ([]pcbRow, error) { return rows, nil }
}

func wantDarwinReason(t *testing.T, name string, err error, reason string) {
	t.Helper()
	var pe *PeerError
	if !errors.As(err, &pe) || pe.Reason != reason {
		t.Errorf("%s: got %v, want reason %s", name, err, reason)
	}
}

// TestResolveDarwinPeerNamesTheSocketOwner is the positive control: one
// ESTABLISHED PCB for the peer's end of our tuple, the same PCB on the second
// read, and kern.proc agreeing on the uid.
func TestResolveDarwinPeerNamesTheSocketOwner(t *testing.T) {
	rows := mustParse(t, encodeTable(ourPCB(), goodPeerPCB()))
	got, err := resolveDarwinPeer(ourLocal, ourRemote, rows, kinfoSays(501), again(rows))
	if err != nil {
		t.Fatal(err)
	}
	if got.UID != 501 || got.LastPID != 4242 || got.Gencnt != 9001 {
		t.Fatalf("peer: %+v", got)
	}
	c := got.caller("alice")
	if c.OS != "darwin" || c.UID != "501" || c.VerifiedBy != "pcblist_n" || c.Cookie != "9001" || c.Username != "alice" {
		t.Fatalf("caller: %+v", c)
	}
	// A dual-stack client: our socket sees an IPv4 peer, the client's PCB
	// carries family 30 with an IPv4 address.
	mapped := goodPeerPCB()
	mapped.family = 30
	rows = mustParse(t, encodeTable(mapped))
	if _, err := resolveDarwinPeer(ourLocal, netip.MustParseAddrPort("[::ffff:127.0.0.1]:50000"), rows, kinfoSays(501), again(rows)); err != nil {
		t.Fatalf("dual-stack client: %v", err)
	}
}

// TestResolveDarwinPeerRefusesFromTheAttackersSide enumerates what a local
// process can arrange in the table: reuse a port, leave a closing socket on
// the tuple, hand the socket to another uid, race the second read, or be a
// userland flow record, and each refuses with the audit reason.
func TestResolveDarwinPeerRefusesFromTheAttackersSide(t *testing.T) {
	with := func(f func(*fakePCB)) fakePCB { p := goodPeerPCB(); f(&p); return p }
	good := mustParse(t, encodeTable(goodPeerPCB()))
	tw := with(func(p *fakePCB) { p.state, p.so, p.gencnt = 10, 0x99, 8000 }) // TIME_WAIT on the same tuple
	cases := []struct {
		name          string
		before, after []pcbRow
		local, remote netip.AddrPort
		kinfo         func(int32) (uint32, error)
		reason        string
	}{
		{"non-loopback peer", good, good, ourLocal, netip.MustParseAddrPort("10.0.0.5:50000"), kinfoSays(501), reasonNotLoopback},
		{"no row at all", mustParse(t, encodeTable()), good, ourLocal, ourRemote, kinfoSays(501), reasonLookupError},
		// macOS 27 shows an unentitled reader only its own process's PCBs:
		// our ESTABLISHED end is there and the peer's, which the kernel must
		// hold while ours is ESTABLISHED, is not.
		{"our end held, the peer's hidden", mustParse(t, encodeTable(ourPCB())), good, ourLocal, ourRemote, kinfoSays(501), reasonTableRestricted},
		{"our end closing, the peer's gone", mustParse(t, encodeTable(func() fakePCB { p := ourPCB(); p.state = 0; return p }())), good, ourLocal, ourRemote, kinfoSays(501), reasonLookupError},
		{"our end held, the peer's a flow record", mustParse(t, encodeTable(ourPCB(), with(func(p *fakePCB) { p.so, p.gencnt, p.uid, p.family = 0, 0, 0, 0 }))), good, ourLocal, ourRemote, kinfoSays(0), reasonLookupError},
		{"another tuple held, ours absent", mustParse(t, encodeTable(func() fakePCB { p := ourPCB(); p.local = netip.MustParseAddrPort("127.0.0.1:1"); return p }())), good, ourLocal, ourRemote, kinfoSays(501), reasonLookupError},
		{"port reuse: a TIME_WAIT PCB beside the live one", mustParse(t, encodeTable(goodPeerPCB(), tw)), good, ourLocal, ourRemote, kinfoSays(501), reasonPeerAmbiguous},
		{"TIME_WAIT alone", mustParse(t, encodeTable(tw)), good, ourLocal, ourRemote, kinfoSays(501), reasonPeerNotEstablished},
		{"CLOSE_WAIT", mustParse(t, encodeTable(with(func(p *fakePCB) { p.state = 5 }))), good, ourLocal, ourRemote, kinfoSays(501), reasonPeerNotEstablished},
		{"userland flow record reading uid 0", mustParse(t, encodeTable(with(func(p *fakePCB) { p.so, p.gencnt, p.uid, p.family = 0, 0, 0, 0 }))), good, ourLocal, ourRemote, kinfoSays(0), reasonLookupError},
		{"kern.proc names another uid (fd handed on)", good, good, ourLocal, ourRemote, kinfoSays(502), reasonSourcesDisagree},
		{"last pid exited", good, good, ourLocal, ourRemote, func(int32) (uint32, error) { return 0, errors.New("input/output error") }, reasonLookupError},
		{"no last pid", mustParse(t, encodeTable(with(func(p *fakePCB) { p.lastPID = 0 }))), good, ourLocal, ourRemote, kinfoSays(501), reasonLookupError},
		{"second read: another socket on the tuple", good, mustParse(t, encodeTable(with(func(p *fakePCB) { p.so = 0x77 }))), ourLocal, ourRemote, kinfoSays(501), reasonSourcesDisagree},
		{"second read: same socket, new generation", good, mustParse(t, encodeTable(with(func(p *fakePCB) { p.gencnt = 9002 }))), ourLocal, ourRemote, kinfoSays(501), reasonSourcesDisagree},
		{"second read: another uid", good, mustParse(t, encodeTable(with(func(p *fakePCB) { p.uid = 0 }))), ourLocal, ourRemote, kinfoSays(501), reasonSourcesDisagree},
		// The descriptor was passed to another process after kern.proc was
		// asked: so_uid stays the creator's, so only so_last_pid shows it.
		{"second read: handed to another pid", good, mustParse(t, encodeTable(with(func(p *fakePCB) { p.lastPID = 4243 }))), ourLocal, ourRemote, kinfoSays(501), reasonSourcesDisagree},
		{"second read: handed to launchd", good, mustParse(t, encodeTable(with(func(p *fakePCB) { p.lastPID = 1 }))), ourLocal, ourRemote, kinfoSays(501), reasonSourcesDisagree},
		{"second read: closing", good, mustParse(t, encodeTable(with(func(p *fakePCB) { p.state = 9 }))), ourLocal, ourRemote, kinfoSays(501), reasonPeerNotEstablished},
		{"second read: gone", good, mustParse(t, encodeTable(ourPCB())), ourLocal, ourRemote, kinfoSays(501), reasonLookupError},
	}
	_, err := resolveDarwinPeer(ourLocal, ourRemote, good, kinfoSays(501), func() ([]pcbRow, error) { return nil, errors.New("sysctl") })
	wantDarwinReason(t, "second read failed", err, reasonLookupError)
	for _, c := range cases {
		_, err := resolveDarwinPeer(c.local, c.remote, c.before, c.kinfo, again(c.after))
		wantDarwinReason(t, c.name, err, c.reason)
	}
}

// The root and daemon uids are not refused here: the self-test needs the
// lookup to name the daemon's own uid, and the accept-time class decision
// (cilockd.md §3.3) closes uid 0 and the daemon uid over Caller.UID. This
// pins that the lookup reports them faithfully, so that decision sees them.
func TestResolveDarwinPeerReportsRootAndDaemonUIDsForTheAcceptDecision(t *testing.T) {
	for _, uid := range []uint32{0, 450} {
		p := goodPeerPCB()
		p.uid = uid
		rows := mustParse(t, encodeTable(p))
		got, err := resolveDarwinPeer(ourLocal, ourRemote, rows, kinfoSays(uid), again(rows))
		if err != nil || got.UID != uid {
			t.Fatalf("uid %d: %+v %v", uid, got, err)
		}
	}
}

// The self-test's negative control reads so_uid four bytes late, onto
// so_last_pid. Pin that the shifted read really changes the answer, so the
// control cannot pass vacuously.
func TestShiftedUIDOffsetMisreads(t *testing.T) {
	b := encodeTable(goodPeerPCB())
	soUIDOffset = 68
	t.Cleanup(func() { soUIDOffset = 64 })
	rows := mustParse(t, b)
	if rows[0].uid != 4242 {
		t.Fatalf("shifted read gave uid %d, want the pid 4242", rows[0].uid)
	}
	if _, err := resolveDarwinPeer(ourLocal, ourRemote, rows, kinfoSays(501), again(rows)); err == nil {
		t.Fatal("a misread uid was accepted; the kern.proc cross-check must refuse it")
	}
}
