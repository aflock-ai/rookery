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
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
)

var (
	ourLocal  = netip.MustParseAddrPort("127.0.0.1:7717")
	ourRemote = netip.MustParseAddrPort("127.0.0.1:50000")
)

// Rows as Linux prints them for the peer of ourLocal<-ourRemote. The kernel
// prints each 32-bit address word in host byte order ("0100007F" for
// 127.0.0.1 on little-endian), so the fixtures are built in the order of the
// machine running the test, as the kernel on that machine would print them.
const (
	tcpHeader  = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	tcp6Header = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	rowTail    = " 01 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0000000000000000 20 4 30 10 -1\n"
)

var (
	lo4       = procHex(ourLocal.Addr())                            // 127.0.0.1
	lo4in6    = procHex(netip.AddrFrom16(ourLocal.Addr().As16()))   // ::ffff:127.0.0.1
	peerRow   = "   1: " + lo4 + ":C350 " + lo4 + ":1E25" + rowTail // 50000 -> 7717
	mappedRow = "   0: " + lo4in6 + ":C350 " + lo4in6 + ":1E25" + rowTail
	// timeWaitRow is the same tuple left by an earlier connection: TIME_WAIT,
	// uid 0, no inode, as the kernel prints a timewait socket.
	timeWaitRow = strings.Replace(strings.Replace(strings.Replace(peerRow, " 01 ", " 06 ", 1), " 1000 ", " 0 ", 1), " 4242 ", " 0 ", 1)
)

// procHex prints an address as /proc/net/tcp{,6} does: 32-bit words in host
// byte order, eight hex digits each.
func procHex(a netip.Addr) string {
	b := a.AsSlice()
	var s strings.Builder
	for i := 0; i < len(b); i += 4 {
		fmt.Fprintf(&s, "%08X", binary.NativeEndian.Uint32(b[i:i+4]))
	}
	return s.String()
}

// The fixture order is the host's, so pin the little-endian spelling once so
// a wrong procHex cannot make every fixture agree with a wrong parser.
func TestProcHexMatchesTheKernelSpelling(t *testing.T) {
	want := map[bool]string{true: "0100007F", false: "7F000001"}[binary.NativeEndian.Uint16([]byte{1, 0}) == 1]
	if lo4 != want || lo4in6 != "0000000000000000"+map[bool]string{true: "FFFF0000", false: "0000FFFF"}[want == "0100007F"]+want {
		t.Fatalf("procHex: %s %s", lo4, lo4in6)
	}
}

func goodDiag() diagRow {
	return diagRow{family: afInet, state: tcpEstablished, src: ourRemote, dst: ourLocal, uid: 1000, inode: 4242, cookie: 0x1234}
}

func goodRows(t *testing.T) []procRow {
	t.Helper()
	rows, err := parseProcNetTCP([]byte(tcpHeader + peerRow))
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestParseProcNetTCP(t *testing.T) {
	rows := goodRows(t)
	want := procRow{local: ourRemote, remote: ourLocal, state: 1, uid: 1000, inode: 4242}
	if len(rows) != 1 || rows[0] != want {
		t.Fatalf("tcp rows %+v, want %+v", rows, want)
	}
	rows, err := parseProcNetTCP([]byte(tcp6Header + mappedRow))
	if err != nil || len(rows) != 1 || unmap(rows[0].local) != ourRemote || !rows[0].local.Addr().Is4In6() {
		t.Fatalf("tcp6 v4-mapped rows %+v: %v", rows, err)
	}
	// A line the parser cannot read whole is an error, never a skipped row.
	for name, in := range map[string]string{
		"empty":         "",
		"no header":     peerRow,
		"wrong header":  "  sl  local_address foo st\n" + peerRow,
		"short row":     tcpHeader + "   1: " + lo4 + ":C350 " + lo4 + ":1E25 01\n",
		"7-digit addr":  tcpHeader + strings.Replace(peerRow, lo4+":C350", lo4[1:]+":C350", 1),
		"bad hex":       tcpHeader + strings.Replace(peerRow, lo4+":C350", lo4[:7]+"G:C350", 1),
		"no port":       tcpHeader + strings.Replace(peerRow, lo4+":C350", lo4, 1),
		"3-digit state": tcpHeader + strings.Replace(peerRow, " 01 ", " 001 ", 1),
		"bad uid":       tcpHeader + strings.Replace(peerRow, " 1000 ", " -1 ", 1),
		"bad inode":     tcpHeader + strings.Replace(peerRow, " 4242 ", " x ", 1),
		"garbage tail":  tcpHeader + peerRow + "junk\n",
	} {
		if _, err := parseProcNetTCP([]byte(in)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// TestCD26_ResolvePeerRefusesFromTheAttackersSide enumerates what a row can
// say and checks that only the fully agreeing ESTABLISHED case yields a uid.
// A refusal never carries a uid, not even 0 from a TIME_WAIT row.
func TestCD26_ResolvePeerRefusesFromTheAttackersSide(t *testing.T) {
	mapped := func(ap netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom16(ap.Addr().As16()), ap.Port())
	}
	cases := []struct {
		name     string
		local    netip.AddrPort
		diag     func(*diagRow)
		rows     string
		overflow uint32
		reason   string
	}{
		{name: "established, agreeing", reason: ""},
		{name: "v4-mapped AF_INET6 client", diag: func(d *diagRow) { d.family, d.src, d.dst = afInet6, mapped(d.src), mapped(d.dst) }, rows: tcp6Header + mappedRow},
		{name: "remote not loopback", local: netip.MustParseAddrPort("10.0.0.1:7717"), reason: reasonNotLoopback},
		{name: "reply for another tuple", diag: func(d *diagRow) { d.src = netip.MustParseAddrPort("127.0.0.1:50001") }, reason: reasonLookupError},
		{name: "reply family unknown", diag: func(d *diagRow) { d.family = 0 }, reason: reasonLookupError},
		{name: "TIME_WAIT row, uid 0 inode 0", diag: func(d *diagRow) { d.state, d.uid, d.inode = 6, 0, 0 }, reason: reasonPeerNotEstablished},
		{name: "NEW_SYN_RECV row", diag: func(d *diagRow) { d.state, d.uid, d.inode = 12, 0, 0 }, reason: reasonPeerNotEstablished},
		{name: "orphaned FIN_WAIT1 in procfs", rows: tcpHeader + strings.Replace(strings.Replace(peerRow, " 01 ", " 04 ", 1), " 1000 ", " 0 ", 1), reason: reasonPeerNotEstablished},
		{name: "no inode", diag: func(d *diagRow) { d.inode = 0 }, reason: reasonLookupError},
		{name: "no cookie", diag: func(d *diagRow) { d.cookie = 0 }, reason: reasonLookupError},
		{name: "INET_DIAG_NOCOOKIE", diag: func(d *diagRow) { d.cookie = noCookie }, reason: reasonLookupError},
		{name: "procfs has no row", rows: tcpHeader, reason: reasonLookupError},
		// procfs repeats a row it is read across while sockets churn; the
		// same row twice is one socket.
		{name: "the same row twice", rows: tcpHeader + peerRow + peerRow, reason: ""},
		{name: "two rows owning different sockets", rows: tcpHeader + peerRow + strings.Replace(peerRow, " 4242 ", " 4243 ", 1), reason: reasonPeerAmbiguous},
		{name: "two rows, one in another state", rows: tcpHeader + peerRow + strings.Replace(peerRow, " 01 ", " 08 ", 1), reason: reasonPeerAmbiguous},
		{name: "a TIME_WAIT row of a reused port beside the live one", rows: tcpHeader + peerRow + timeWaitRow, reason: ""},
		{name: "a TIME_WAIT row of a reused port, twice, alone", rows: tcpHeader + timeWaitRow + timeWaitRow, reason: reasonPeerNotEstablished},
		{name: "an ownerless ESTABLISHED row alone", rows: tcpHeader + strings.Replace(peerRow, " 4242 ", " 0 ", 1), reason: reasonPeerNotEstablished},
		{name: "rows in tcp and tcp6 for one tuple", rows: tcpHeader + peerRow + mappedRow, reason: reasonPeerAmbiguous},
		{name: "procfs uid differs", rows: tcpHeader + strings.Replace(peerRow, " 1000 ", " 1001 ", 1), reason: reasonSourcesDisagree},
		{name: "procfs inode differs", rows: tcpHeader + strings.Replace(peerRow, " 4242 ", " 4243 ", 1), reason: reasonSourcesDisagree},
		{name: "kernel overflowuid", overflow: 1000, reason: reasonOverflowUID},
		{name: "default overflowuid", diag: func(d *diagRow) { d.uid = 65534 }, rows: tcpHeader + strings.Replace(peerRow, " 1000 ", " 65534 ", 1), overflow: 70000, reason: reasonOverflowUID},
		{name: "invalid uid", diag: func(d *diagRow) { d.uid = invalidUID }, rows: tcpHeader + strings.Replace(peerRow, " 1000 ", " 4294967295 ", 1), reason: reasonOverflowUID},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := goodDiag()
			if c.diag != nil {
				c.diag(&d)
			}
			rows := goodRows(t)
			if c.rows != "" {
				var err error
				if rows, err = parseProcNetTCP([]byte(c.rows)); err != nil {
					t.Fatal(err)
				}
			}
			local := ourLocal
			if c.local.IsValid() {
				local = c.local
			}
			overflow := c.overflow
			if overflow == 0 {
				overflow = 65534
			}
			id, err := resolvePeer(local, ourRemote, d, rows, overflow)
			if c.reason == "" {
				if err != nil || id != (kernelPeer{UID: 1000, Inode: 4242, Cookie: 0x1234}) {
					t.Fatalf("got %+v, %v", id, err)
				}
				return
			}
			var pe *PeerError
			if !errors.As(err, &pe) || pe.Reason != c.reason || id != (kernelPeer{}) {
				t.Fatalf("got %+v, %v; want refusal %s and no identity", id, err, c.reason)
			}
		})
	}
}

// The OS-neutral Caller renders the Linux uid and cookie as unsigned decimal.
func TestKernelPeerRendersAsCaller(t *testing.T) {
	got := kernelPeer{UID: 4294967294, Inode: 4242, Cookie: 1<<63 + 5}.caller("alice")
	want := Caller{OS: "linux", UID: "4294967294", Username: "alice", VerifiedBy: "sock_diag", Cookie: "9223372036854775813"}
	if got != want {
		t.Fatalf("caller %+v, want %+v", got, want)
	}
}

func TestDiagRequestIsAnExactLookup(t *testing.T) {
	ne := binary.NativeEndian
	b := encodeDiagRequest(9, ourLocal, ourRemote, noCookie)
	if len(b) != 72 || ne.Uint32(b) != 72 || ne.Uint16(b[4:]) != sockDiagByFamily || ne.Uint16(b[6:]) != nlmFRequest || ne.Uint32(b[8:]) != 9 {
		t.Fatalf("header % x: want one SOCK_DIAG_BY_FAMILY request, NLM_F_REQUEST only (no NLM_F_DUMP)", b[:16])
	}
	r := b[16:]
	if r[0] != afInet || r[1] != ipprotoTCP || ne.Uint32(r[4:]) != ^uint32(0) {
		t.Fatalf("req % x", r[:8])
	}
	id := r[8:]
	if binary.BigEndian.Uint16(id) != 50000 || binary.BigEndian.Uint16(id[2:]) != 7717 ||
		netip.AddrFrom4([4]byte(id[4:8])) != ourRemote.Addr() || netip.AddrFrom4([4]byte(id[20:24])) != ourLocal.Addr() {
		t.Fatalf("sockid names the wrong ends: % x", id[:40])
	}
	if ne.Uint64(id[40:]) != noCookie {
		t.Fatalf("cookie % x, want INET_DIAG_NOCOOKIE", id[40:48])
	}
}

// diagReply is what the kernel sends for an exact lookup.
func diagReply(seq uint32, d diagRow) []byte {
	ne := binary.NativeEndian
	b := make([]byte, 16+72)
	ne.PutUint32(b, uint32(len(b)))
	ne.PutUint16(b[4:], sockDiagByFamily)
	ne.PutUint32(b[8:], seq)
	p := b[16:]
	p[0], p[1] = d.family, d.state
	binary.BigEndian.PutUint16(p[4:], d.src.Port())
	binary.BigEndian.PutUint16(p[6:], d.dst.Port())
	copy(p[8:24], d.src.Addr().AsSlice())
	copy(p[24:40], d.dst.Addr().AsSlice())
	ne.PutUint32(p[44:], uint32(d.cookie)) // idiag_cookie[0] is the low word
	ne.PutUint32(p[48:], uint32(d.cookie>>32))
	ne.PutUint32(p[64:], d.uid)
	ne.PutUint32(p[68:], d.inode)
	return b
}

func TestDecodeDiagReply(t *testing.T) {
	d, err := decodeDiagReply(diagReply(3, goodDiag()), 3)
	if err != nil || d != goodDiag() {
		t.Fatalf("decoded %+v, %v", d, err)
	}
	errMsg := make([]byte, 20)
	binary.NativeEndian.PutUint32(errMsg, 20)
	binary.NativeEndian.PutUint16(errMsg[4:], nlmsgError)
	binary.NativeEndian.PutUint32(errMsg[8:], 3)
	binary.NativeEndian.PutUint32(errMsg[16:], uint32(0xFFFFFFFE)) // -ENOENT
	dirty := diagReply(3, goodDiag())
	dirty[16+8+5] = 1 // a byte past the AF_INET address
	wrongType := diagReply(3, goodDiag())
	binary.NativeEndian.PutUint16(wrongType[4:], 3)
	for name, b := range map[string][]byte{
		"NLMSG_ERROR ENOENT": errMsg,
		"other sequence":     diagReply(4, goodDiag()),
		"two messages":       append(diagReply(3, goodDiag()), diagReply(3, goodDiag())...),
		"truncated":          diagReply(3, goodDiag())[:60],
		"short":              make([]byte, 8),
		"NLMSG_DONE":         wrongType,
		"AF_INET padding":    dirty,
	} {
		if d, err := decodeDiagReply(b, 3); err == nil || d != (diagRow{}) {
			t.Errorf("%s: decoded %+v", name, d)
		}
	}
}

// TestCD9_NoDecisionReadsProcPID is cilockd.md §16 test 9 at the source: the
// only procfs paths the package names are the connection tables, the
// overflowuid sysctl, and the daemon's own fd table. A path built from a
// peer's pid would need a literal "/proc/" prefix that is not on this list.
func TestCD9_NoDecisionReadsProcPID(t *testing.T) {
	allowed := map[string]bool{
		"/proc/net/tcp": true, "/proc/net/tcp6": true,
		"/proc/sys/kernel/overflowuid": true, "/proc/self/fd/": true,
	}
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if s, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(s, "/proc") && !allowed[s] {
				t.Errorf("%s: procfs path %q is not one the lookup may read", fset.Position(lit.Pos()), s)
			}
			return true
		})
	}
}
