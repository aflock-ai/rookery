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
	"hash/crc32"
	"net"
	"net/netip"
	"os"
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
	stunMagic          = 0x2112A442
	stunBindingReq     = 0x0001
	stunBindingOK      = 0x0101
	stunXORMapped      = 0x0020
	stunMapped         = 0x0001
	stunFingerprint    = 0x8028
	stunFingerprintXOR = 0x5354554e
	stunHeaderLen      = 20
	reflectAttempts    = 4
	reflectWait        = 500 * time.Millisecond
)

// ErrReflect wraps every refusal of a reflector's answer.
var ErrReflect = errors.New("quiclink: reflector answer")

// stunSoftware pads a Binding request with a SOFTWARE attribute (0x8022,
// comprehension-optional, so any server ignores it) to 48 bytes. The
// platform's reflector answers only a request at least as large as its answer
// (44 bytes for IPv6) so it can never amplify (judge-api/pkg/computestun).
const stunSoftware = "cilock-workspace-link   " // 24 bytes, a multiple of 4

// bindingRequest is a Binding request carrying only the SOFTWARE padding.
func bindingRequest() (req []byte, txid [12]byte, err error) {
	if _, err = rand.Read(txid[:]); err != nil {
		return nil, txid, err
	}
	req = make([]byte, stunHeaderLen, stunHeaderLen+4+len(stunSoftware))
	binary.BigEndian.PutUint16(req[0:], stunBindingReq)
	binary.BigEndian.PutUint16(req[2:], uint16(4+len(stunSoftware)))
	binary.BigEndian.PutUint32(req[4:], stunMagic)
	copy(req[8:], txid[:])
	req = binary.BigEndian.AppendUint16(req, 0x8022)
	req = binary.BigEndian.AppendUint16(req, uint16(len(stunSoftware)))
	return append(req, stunSoftware...), txid, nil
}

// ParseBindingResponse reads a Binding success response and returns the
// XOR-MAPPED-ADDRESS in it, refusing any packet that is not an answer to
// the request carrying txid. It validates every attribute, not only the one it
// returns: each must fit the message, the message carries exactly one
// XOR-MAPPED-ADDRESS, a FINGERPRINT must be last and match, and a
// comprehension-required attribute a binding answer does not carry is refused
// (RFC 5389 7.3.3: the client discards such a response).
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
	if n%4 != 0 {
		return bad("length %d is not a whole number of padded attributes", n)
	}
	var (
		mapped netip.AddrPort
		found  bool
	)
	for off := stunHeaderLen; off < len(b); {
		// n%4 == 0, so at least a whole attribute header remains here.
		end, ap, err := attribute(b, off, txid)
		if err != nil {
			return netip.AddrPort{}, err
		}
		if ap.IsValid() {
			if found {
				return bad("more than one XOR-MAPPED-ADDRESS")
			}
			mapped, found = ap, true
		}
		off = end
	}
	if !found {
		return bad("no XOR-MAPPED-ADDRESS")
	}
	return mapped, nil
}

// attribute checks the attribute at b[off:] and returns where the next one
// starts and, for an XOR-MAPPED-ADDRESS, the address in it.
func attribute(b []byte, off int, txid [12]byte) (int, netip.AddrPort, error) {
	bad := func(format string, args ...any) (int, netip.AddrPort, error) {
		return 0, netip.AddrPort{}, fmt.Errorf("%w: %s", ErrReflect, fmt.Sprintf(format, args...))
	}
	typ, l := binary.BigEndian.Uint16(b[off:]), int(binary.BigEndian.Uint16(b[off+2:]))
	end := off + 4 + (l+3)&^3
	if end > len(b) {
		return bad("attribute %#04x overruns the message", typ)
	}
	v := b[off+4 : off+4+l]
	switch {
	case typ == stunXORMapped:
		ap, err := xorMapped(v, txid)
		return end, ap, err
	case typ == stunMapped:
		// The classic form some servers send beside the XOR one. Only its
		// shape is checked; the XOR form is the one returned.
		if !addressShape(v) {
			return bad("MAPPED-ADDRESS of %d bytes is not an address of a known family", len(v))
		}
	case typ == stunFingerprint:
		if end != len(b) {
			return bad("FINGERPRINT is not the last attribute")
		}
		if l != 4 || binary.BigEndian.Uint32(v) != crc32.ChecksumIEEE(b[:off])^stunFingerprintXOR {
			return bad("FINGERPRINT does not match the message")
		}
	case typ < 0x8000:
		return bad("comprehension-required attribute %#04x is not one a binding answer carries", typ)
	}
	return end, netip.AddrPort{}, nil
}

// addressShape reports whether v is a (XOR-)MAPPED-ADDRESS value of a known
// family and the length that family takes.
func addressShape(v []byte) bool {
	return len(v) >= 4 && ((v[1] == 1 && len(v) == 8) || (v[1] == 2 && len(v) == 20))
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
// packets that are not the answer. Each attempt that times out sends the
// request again; any other read error ends it.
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
		ap, err := awaitAnswer(ctx, pc, server, txid, buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue // this attempt timed out; send again
		}
		return ap, err
	}
	return netip.AddrPort{}, fmt.Errorf("%w: no answer from %s after %d tries", ErrReflect, server, reflectAttempts)
}

// awaitAnswer reads from pc until the answer to txid arrives from server, the
// read deadline passes (an error that is os.ErrDeadlineExceeded), another read
// error happens, or ctx ends.
func awaitAnswer(ctx context.Context, pc net.PacketConn, server net.Addr, txid [12]byte, buf []byte) (netip.AddrPort, error) {
	for {
		if ctx.Err() != nil {
			return netip.AddrPort{}, ctx.Err()
		}
		n, from, err := pc.ReadFrom(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return netip.AddrPort{}, err
		}
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("quiclink: reading the reflector's answer: %w", err)
		}
		if from.String() != server.String() {
			continue
		}
		if ap, err := ParseBindingResponse(buf[:n], txid); err == nil {
			return ap, nil
		}
	}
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
