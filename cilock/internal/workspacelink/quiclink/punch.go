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
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// The workspace has no inbound rule (design 4.6), so the first packet of every
// link is one the node sends out. Two pieces make that work:
//
//   - Reflect asks a UDP reflector (an RFC 5389 STUN Binding server, the one
//     platform endpoint this needs) what public address and port a socket has,
//     so each side can tell the platform where to reach it.
//   - Punch sends a datagram to the peer's reported address, over and over,
//     from the same socket QUIC then uses. The node's security group and the
//     agent's NAT each record the flow and admit the peer's replies.
//
// Both use the socket QUIC runs on; a different socket would have a different
// public port.

const (
	stunMagic       = 0x2112A442
	stunBindingReq  = 0x0001
	stunBindingOK   = 0x0101
	stunXORMapped   = 0x0020
	stunHeaderLen   = 20
	reflectAttempts = 4
	reflectWait     = 500 * time.Millisecond
)

// ErrReflect wraps every refusal of a reflector's answer.
var ErrReflect = errors.New("quiclink: reflector answer")

// bindingRequest is a Binding request with no attributes.
func bindingRequest() (req []byte, txid [12]byte, err error) {
	if _, err = rand.Read(txid[:]); err != nil {
		return nil, txid, err
	}
	req = make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(req[0:], stunBindingReq)
	binary.BigEndian.PutUint32(req[4:], stunMagic)
	copy(req[8:], txid[:])
	return req, txid, nil
}

// ParseBindingResponse reads a Binding success response and returns the
// XOR-MAPPED-ADDRESS in it, refusing any packet that is not an answer to
// the request carrying txid.
func ParseBindingResponse(b []byte, txid [12]byte) (netip.AddrPort, error) {
	bad := func(format string, args ...any) (netip.AddrPort, error) {
		return netip.AddrPort{}, fmt.Errorf("%w: %s", ErrReflect, fmt.Sprintf(format, args...))
	}
	if len(b) < stunHeaderLen {
		return bad("%d bytes is shorter than a header", len(b))
	}
	if binary.BigEndian.Uint16(b[0:]) != stunBindingOK || binary.BigEndian.Uint32(b[4:]) != stunMagic {
		return bad("not a binding success response")
	}
	if [12]byte(b[8:20]) != txid {
		return bad("transaction id is not ours")
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n != len(b)-stunHeaderLen {
		return bad("length field %d does not match %d bytes of attributes", n, len(b)-stunHeaderLen)
	}
	attrs := b[stunHeaderLen:]
	for len(attrs) >= 4 {
		typ, l := binary.BigEndian.Uint16(attrs), int(binary.BigEndian.Uint16(attrs[2:]))
		pad := (l + 3) &^ 3
		if 4+pad > len(attrs) {
			return bad("attribute %#x overruns the message", typ)
		}
		if typ == stunXORMapped {
			return xorMapped(attrs[4:4+l], txid)
		}
		attrs = attrs[4+pad:]
	}
	return bad("no XOR-MAPPED-ADDRESS")
}

func xorMapped(v []byte, txid [12]byte) (netip.AddrPort, error) {
	if len(v) < 4 {
		return netip.AddrPort{}, fmt.Errorf("%w: XOR-MAPPED-ADDRESS of %d bytes", ErrReflect, len(v))
	}
	port := binary.BigEndian.Uint16(v[2:]) ^ (stunMagic >> 16)
	var cookie [4]byte
	binary.BigEndian.PutUint32(cookie[:], stunMagic)
	switch {
	case v[1] == 1 && len(v) == 8:
		var a [4]byte
		for i := range a {
			a[i] = v[4+i] ^ cookie[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom4(a), port), nil
	case v[1] == 2 && len(v) == 20:
		mask := append(cookie[:], txid[:]...)
		var a [16]byte
		for i := range a {
			a[i] = v[4+i] ^ mask[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(a), port), nil
	}
	return netip.AddrPort{}, fmt.Errorf("%w: address family %d with %d bytes", ErrReflect, v[1], len(v))
}

// Reflect returns the public address and port pc has, as seen by the reflector
// at server. Call it before QUIC uses pc: it reads from pc, and ignores
// packets that are not the answer.
func Reflect(ctx context.Context, pc net.PacketConn, server net.Addr) (netip.AddrPort, error) {
	req, txid, err := bindingRequest()
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer func() { _ = pc.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, 1500)
	for i := 0; i < reflectAttempts; i++ {
		if _, err := pc.WriteTo(req, server); err != nil {
			return netip.AddrPort{}, err
		}
		_ = pc.SetReadDeadline(time.Now().Add(reflectWait))
		for {
			if ctx.Err() != nil {
				return netip.AddrPort{}, ctx.Err()
			}
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				break // this attempt timed out; send again
			}
			if from.String() != server.String() {
				continue
			}
			if ap, err := ParseBindingResponse(buf[:n], txid); err == nil {
				return ap, nil
			}
		}
	}
	return netip.AddrPort{}, fmt.Errorf("%w: no answer from %s after %d tries", ErrReflect, server, reflectAttempts)
}

// punchPacket is one byte with the QUIC fixed bit clear, so a QUIC endpoint
// drops it without a reply. Its only job is to leave this socket.
var punchPacket = []byte{0}

// Punch sends a datagram to remote from pc every interval until ctx ends. The
// node runs it from the moment it pulls a grant until the agent's connection
// arrives; it creates the flow that admits the agent's packets.
func Punch(ctx context.Context, pc net.PacketConn, remote net.Addr, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		_, _ = pc.WriteTo(punchPacket, remote)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
