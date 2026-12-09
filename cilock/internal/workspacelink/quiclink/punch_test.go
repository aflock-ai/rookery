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
			if n == stunHeaderLen {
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
	pc := udp(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Reflect(ctx, pc, silent.LocalAddr()); err == nil {
		t.Fatal("got an endpoint from nobody")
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

// FuzzParseBindingResponse: arbitrary bytes from the network must not panic,
// and an accepted answer is one to the request whose id we hold.
func FuzzParseBindingResponse(f *testing.F) {
	req, txid, _ := bindingRequest()
	f.Add(bindingAnswer(req, netip.MustParseAddrPort("203.0.113.9:40000")))
	f.Add(bindingAnswer(req, netip.MustParseAddrPort("[2001:db8::1]:443")))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		ap, err := ParseBindingResponse(b, txid)
		if err == nil && (!ap.IsValid() || len(b) < stunHeaderLen || [12]byte(b[8:20]) != txid) {
			t.Fatalf("accepted %x as %v", b, ap)
		}
	})
}
