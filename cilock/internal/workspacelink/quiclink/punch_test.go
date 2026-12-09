// jade:ring local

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

package quiclink

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net"
	"net/netip"
	"testing"
	"time"
)

// bindingAnswer builds the success response a reflector sends to a packet
// that came from ap, for the request req.
func bindingAnswer(req []byte, ap netip.AddrPort) []byte {
	var attr []byte
	cookie := make([]byte, 4)
	binary.BigEndian.PutUint32(cookie, stunMagic)
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, ap.Port()^(stunMagic>>16))
	if ap.Addr().Is4() {
		a := ap.Addr().As4()
		for i := range a {
			a[i] ^= cookie[i]
		}
		attr = append([]byte{0, 1}, port...)
		attr = append(attr, a[:]...)
	} else {
		a := ap.Addr().As16()
		mask := append(cookie, req[8:20]...)
		for i := range a {
			a[i] ^= mask[i]
		}
		attr = append([]byte{0, 2}, port...)
		attr = append(attr, a[:]...)
	}
	out := make([]byte, stunHeaderLen, stunHeaderLen+4+len(attr))
	binary.BigEndian.PutUint16(out[0:], stunBindingOK)
	binary.BigEndian.PutUint16(out[2:], uint16(4+len(attr)))
	binary.BigEndian.PutUint32(out[4:], stunMagic)
	copy(out[8:], req[8:20])
	out = binary.BigEndian.AppendUint16(out, stunXORMapped)
	out = binary.BigEndian.AppendUint16(out, uint16(len(attr)))
	return append(out, attr...)
}

// reflector answers Binding requests on pc until the test ends.
func reflector(t *testing.T) net.Addr {
	t.Helper()
	pc := udp(t)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n >= stunHeaderLen {
				_, _ = pc.WriteTo(bindingAnswer(buf[:n], from.(*net.UDPAddr).AddrPort()), from)
			}
		}
	}()
	return pc.LocalAddr()
}

func TestReflectReportsTheSocketsOwnEndpoint(t *testing.T) {
	srv := reflector(t)
	pc := udp(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := Reflect(ctx, pc, srv)
	if err != nil {
		t.Fatal(err)
	}
	if want := pc.LocalAddr().(*net.UDPAddr).AddrPort(); got != want {
		t.Fatalf("reflected %v, socket is %v", got, want)
	}
}

func TestReflectIgnoresAnswersFromElsewhereAndTimesOut(t *testing.T) {
	silent := udp(t) // a "reflector" that never answers
	pc := &countingConn{PacketConn: udp(t)}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Reflect(ctx, pc, silent.LocalAddr()); !errors.Is(err, ErrReflect) {
		t.Fatalf("err = %v, want %v after every attempt timed out", err, ErrReflect)
	}
	if pc.writes != reflectAttempts {
		t.Fatalf("sent %d requests to a silent reflector, want %d (each timeout retries)", pc.writes, reflectAttempts)
	}
}

func TestParseBindingResponseRefusals(t *testing.T) {
	req, txid, err := bindingRequest()
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort("203.0.113.9:40000")
	good := bindingAnswer(req, ap)
	if got, err := ParseBindingResponse(good, txid); err != nil || got != ap {
		t.Fatalf("control: %v %v", got, err)
	}
	v6 := netip.MustParseAddrPort("[2001:db8::1]:443")
	if got, err := ParseBindingResponse(bindingAnswer(req, v6), txid); err != nil || got != v6 {
		t.Fatalf("v6 control: %v %v", got, err)
	}
	mut := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	other := txid
	other[0] ^= 1
	for name, b := range map[string][]byte{
		"empty":            nil,
		"short":            good[:10],
		"request echoed":   req,
		"error class":      mut(func(b []byte) []byte { b[0], b[1] = 0x01, 0x11; return b }),
		"bad cookie":       mut(func(b []byte) []byte { b[4] ^= 1; return b }),
		"other txid":       mut(func(b []byte) []byte { b[8] ^= 1; return b }),
		"length too big":   mut(func(b []byte) []byte { b[3] += 4; return b }),
		"length too small": mut(func(b []byte) []byte { b[3] -= 4; return b[:len(b)-4] }),
		"truncated attr":   good[:len(good)-2],
		"no mapped attr":   mut(func(b []byte) []byte { b[stunHeaderLen+1] = 0x21; return b }),
		"unknown family":   mut(func(b []byte) []byte { b[stunHeaderLen+5] = 9; return b }),
		"attr overruns":    mut(func(b []byte) []byte { b[stunHeaderLen+3] = 200; return b }),
	} {
		if _, err := ParseBindingResponse(b, txid); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseBindingResponse(good, other); err == nil {
		t.Error("an answer to another request was accepted")
	}
}

// The platform reflector answers only a request at least as large as its
// answer (44 bytes for IPv6), so the request is padded past that and stays a
// well-formed Binding request: length field equal to the attribute bytes, a
// multiple of four, one comprehension-optional attribute.
func TestBindingRequestIsPaddedPastTheLargestAnswer(t *testing.T) {
	req, _, err := bindingRequest()
	if err != nil {
		t.Fatal(err)
	}
	if len(req) < 44 {
		t.Fatalf("%d-byte request; the reflector will not answer below 44", len(req))
	}
	n := int(binary.BigEndian.Uint16(req[2:]))
	if n != len(req)-stunHeaderLen || n%4 != 0 {
		t.Fatalf("length field %d for %d attribute bytes", n, len(req)-stunHeaderLen)
	}
	if typ, l := binary.BigEndian.Uint16(req[20:]), int(binary.BigEndian.Uint16(req[22:])); typ < 0x8000 || 4+l != n {
		t.Fatalf("attribute %#x of %d bytes", typ, l)
	}
}

func TestPunchPacketIsNotQUICAndStopsWithItsContext(t *testing.T) {
	if punchPacket[0]&0x40 != 0 {
		t.Fatalf("punch byte %#x has the QUIC fixed bit set", punchPacket[0])
	}
	sink := udp(t)
	pc := udp(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Punch(ctx, pc, sink.LocalAddr(), 10*time.Millisecond); close(done) }()
	buf := make([]byte, 16)
	for i := 0; i < 3; i++ {
		_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := sink.ReadFrom(buf)
		if err != nil || n != 1 || from.String() != pc.LocalAddr().String() {
			t.Fatalf("punch %d: n=%d from=%v err=%v", i, n, from, err)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Punch outlived its context")
	}
}

func TestLinkSurvivesPunchTrafficOnTheSameSocket(t *testing.T) {
	r := newRig(t)
	// A peer that is punching at the node while the agent dials it.
	pc := udp(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Punch(ctx, pc, r.addr, 5*time.Millisecond)
	dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
	defer dcancel()
	l, err := Dial(dctx, pc, r.addr, r.aid, r.nid.Digest)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}

// fuzzTxid is the transaction id the fuzz harness answers. It is fixed, so a
// seed or corpus entry one fuzz process saved passes the id check in every
// other process and reaches the attribute parser.
var fuzzTxid = [12]byte{'c', 'i', 'l', 'o', 'c', 'k', '-', 'f', 'u', 'z', 'z', '1'}

// fuzzSeeds are valid answers to fuzzTxid: one each of the shapes the parser
// accepts, so the fuzzer starts from packets that pass the id check.
func fuzzSeeds() [][]byte {
	req := make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(req[0:], stunBindingReq)
	binary.BigEndian.PutUint32(req[4:], stunMagic)
	copy(req[8:], fuzzTxid[:])
	v4 := bindingAnswer(req, netip.MustParseAddrPort("203.0.113.9:40000"))
	return [][]byte{
		v4,
		bindingAnswer(req, netip.MustParseAddrPort("[2001:db8::1]:443")),
		withFingerprint(withAttr(v4, 0x8022, []byte("reflector"))),
		withAttr(v4, stunMapped, []byte{0, 1, 0x9c, 0x40, 203, 0, 113, 9}),
	}
}

// FuzzParseBindingResponse: arbitrary bytes from the network must not panic,
// and an accepted answer is one to the request whose id we hold, and a whole
// number of padded attributes long.
func FuzzParseBindingResponse(f *testing.F) {
	for _, s := range fuzzSeeds() {
		f.Add(s)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		ap, err := ParseBindingResponse(b, fuzzTxid)
		if err == nil && (!ap.IsValid() || len(b) < stunHeaderLen || [12]byte(b[8:20]) != fuzzTxid || len(b)%4 != 0) {
			t.Fatalf("accepted %x as %v", b, ap)
		}
	})
}

// TestFuzzSeedsReachTheParser holds the harness to its purpose: every seed it
// registers is an answer the parser accepts, not a packet the id check drops.
func TestFuzzSeedsReachTheParser(t *testing.T) {
	for i, s := range fuzzSeeds() {
		if _, err := ParseBindingResponse(s, fuzzTxid); err != nil {
			t.Errorf("seed %d: %v", i, err)
		}
	}
}

// withAttr appends one attribute, padded, and fixes the length field.
func withAttr(msg []byte, typ uint16, v []byte) []byte {
	out := append([]byte(nil), msg...)
	out = binary.BigEndian.AppendUint16(out, typ)
	out = binary.BigEndian.AppendUint16(out, uint16(len(v)))
	out = append(out, v...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)-stunHeaderLen))
	return out
}

// withRaw appends raw bytes after the attributes and fixes the length field.
func withRaw(msg, raw []byte) []byte {
	out := append(append([]byte(nil), msg...), raw...)
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)-stunHeaderLen))
	return out
}

// withFingerprint appends a FINGERPRINT computed as RFC 5389 15.5 defines it:
// the CRC of everything before it, with the length field already counting it.
func withFingerprint(msg []byte) []byte {
	out := withAttr(msg, stunFingerprint, make([]byte, 4))
	binary.BigEndian.PutUint32(out[len(out)-4:], crc32.ChecksumIEEE(out[:len(out)-8])^stunFingerprintXOR)
	return out
}

// TestParseBindingResponseValidatesTheWholeMessage is a forger who answers
// with a good XOR-MAPPED-ADDRESS first and puts something after it.
func TestParseBindingResponseValidatesTheWholeMessage(t *testing.T) {
	req, txid, err := bindingRequest()
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort("203.0.113.9:40000")
	good := bindingAnswer(req, ap)
	classic := []byte{0, 1, 0x9c, 0x40, 203, 0, 113, 9}
	for name, b := range map[string][]byte{
		"plain":                     good,
		"with SOFTWARE":             withAttr(good, 0x8022, []byte("reflector 1")),
		"with MAPPED-ADDRESS":       withAttr(good, stunMapped, classic),
		"with FINGERPRINT":          withFingerprint(good),
		"SOFTWARE then FINGERPRINT": withFingerprint(withAttr(good, 0x8022, []byte("r"))),
	} {
		if got, err := ParseBindingResponse(b, txid); err != nil || got != ap {
			t.Errorf("control %s: %v %v", name, got, err)
		}
	}
	second := bindingAnswer(req, netip.MustParseAddrPort("198.51.100.7:1"))[stunHeaderLen:]
	overrun := withAttr(good, 0x8022, []byte("abcd"))
	binary.BigEndian.PutUint16(overrun[len(overrun)-6:], 200) // the trailing attribute claims 200 bytes
	badFP := withFingerprint(good)
	badFP[len(badFP)-1] ^= 1
	// A FINGERPRINT whose CRC is right for the message as sent, SOFTWARE
	// after it included in the length, so only its position is wrong.
	notLast := withAttr(withAttr(good, stunFingerprint, make([]byte, 4)), 0x8022, []byte("x"))
	binary.BigEndian.PutUint32(notLast[len(good)+4:], crc32.ChecksumIEEE(notLast[:len(good)])^stunFingerprintXOR)
	for name, b := range map[string][]byte{
		"second XOR-MAPPED-ADDRESS":   withRaw(good, second),
		"trailing attribute overruns": overrun,
		"unknown required attribute":  withAttr(good, 0x7777, []byte{1, 2, 3, 4}),
		"MESSAGE-INTEGRITY":           withAttr(good, 0x0008, make([]byte, 20)),
		"ERROR-CODE":                  withAttr(good, 0x0009, []byte{0, 0, 4, 0}),
		"bad MAPPED-ADDRESS":          withAttr(good, stunMapped, []byte{0, 9, 0, 0}),
		"FINGERPRINT that is wrong":   badFP,
		"FINGERPRINT not last":        notLast,
		"two stray bytes at the end":  withRaw(good, []byte{0x80, 0x22}),
	} {
		if got, err := ParseBindingResponse(b, txid); err == nil {
			t.Errorf("%s: accepted as %v", name, got)
		}
	}
}

// countingConn counts writes; with err set, every read fails with it.
type countingConn struct {
	net.PacketConn
	err    error
	writes int
}

func (c *countingConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.err != nil {
		return 0, nil, c.err
	}
	return c.PacketConn.ReadFrom(b)
}

func (c *countingConn) WriteTo(b []byte, a net.Addr) (int, error) {
	c.writes++
	return c.PacketConn.WriteTo(b, a)
}

func TestReflectStopsOnAReadErrorThatIsNotATimeout(t *testing.T) {
	errSock := errors.New("socket gone")
	c := &countingConn{PacketConn: udp(t), err: errSock}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := Reflect(ctx, c, udp(t).LocalAddr())
	if !errors.Is(err, errSock) {
		t.Fatalf("err = %v, want the read error", err)
	}
	if c.writes != 1 {
		t.Fatalf("sent %d requests after a read error that is not a timeout, want 1", c.writes)
	}
}
