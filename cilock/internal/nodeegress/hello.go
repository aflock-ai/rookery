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

package nodeegress

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/cryptobyte"
)

// TLS codepoints (RFC 8446 §4.2, RFC 7301, draft-ietf-tls-esni).
const (
	recordHandshake  = 0x16
	handshakeHello   = 1
	maxRecordPayload = 16384
	extServerName    = 0
	extALPN          = 16
	extECH           = 0xfe0d
)

type clientHello struct {
	sni  []string // every server_name entry, in order
	alpn []string // offered protocols, client bytes: map before recording
	ech  bool
}

// readClientHello reads exactly one TLS record, which must hold one whole
// ClientHello, and returns the record's bytes for forwarding. A hello split
// across records is refused: the SNI check needs the whole message, and a
// bounded read must not wait on a second record the client chooses to delay.
func readClientHello(r io.Reader) ([]byte, clientHello, error) {
	rec := make([]byte, 5, 5+maxRecordPayload)
	if _, err := io.ReadFull(r, rec); err != nil {
		return nil, clientHello{}, err
	}
	n := int(binary.BigEndian.Uint16(rec[3:]))
	if rec[0] != recordHandshake || rec[1] != 3 || rec[2] < 1 || rec[2] > 3 || n == 0 || n > maxRecordPayload {
		return nil, clientHello{}, errors.New("first bytes are not a TLS handshake record")
	}
	rec = rec[:5+n]
	if _, err := io.ReadFull(r, rec[5:]); err != nil {
		return nil, clientHello{}, err
	}
	ch, err := parseClientHello(rec[5:])
	return rec, ch, err
}

func parseClientHello(b []byte) (clientHello, error) {
	var ch clientHello
	exts, err := helloExtensions(b)
	if err != nil {
		return ch, err
	}
	seen := map[uint16]bool{}
	for !exts.Empty() {
		var et uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&et) || !exts.ReadUint16LengthPrefixed(&data) {
			return ch, errors.New("malformed extension")
		}
		if seen[et] {
			return ch, fmt.Errorf("extension %#x repeated", et) // RFC 8446 §4.2 forbids it
		}
		seen[et] = true
		if err := ch.readExtension(et, data); err != nil {
			return ch, fmt.Errorf("extension %#x: %w", et, err)
		}
	}
	return ch, nil
}

// helloExtensions checks that b is exactly one ClientHello handshake message
// and returns its extensions block.
func helloExtensions(b []byte) (cryptobyte.String, error) {
	s := cryptobyte.String(b)
	var typ uint8
	var body, sessID, suites, comp, exts cryptobyte.String
	if !s.ReadUint8(&typ) || typ != handshakeHello || !s.ReadUint24LengthPrefixed(&body) || !s.Empty() {
		return nil, errors.New("record is not exactly one ClientHello")
	}
	if !body.Skip(2+32) || !body.ReadUint8LengthPrefixed(&sessID) || !body.ReadUint16LengthPrefixed(&suites) ||
		!body.ReadUint8LengthPrefixed(&comp) || !body.ReadUint16LengthPrefixed(&exts) || !body.Empty() {
		return nil, errors.New("malformed ClientHello")
	}
	return exts, nil
}

// readExtension records the three extensions the proxy judges and skips
// the rest.
func (ch *clientHello) readExtension(et uint16, data cryptobyte.String) error {
	var err error
	switch et {
	case extServerName:
		ch.sni, err = readList(data, func(l *cryptobyte.String) (string, bool) {
			var nt uint8
			var name cryptobyte.String
			ok := l.ReadUint8(&nt) && nt == 0 && l.ReadUint16LengthPrefixed(&name)
			return string(name), ok
		})
	case extALPN:
		ch.alpn, err = readList(data, func(l *cryptobyte.String) (string, bool) {
			var p cryptobyte.String
			ok := l.ReadUint8LengthPrefixed(&p) && len(p) > 0
			return string(p), ok
		})
	case extECH:
		ch.ech = true
	}
	return err
}

// readList reads a non-empty uint16-prefixed list that must be consumed
// exactly. next reports false on a malformed or disallowed entry, which
// refuses the whole hello: a server_name of a type other than host_name is
// a name the SNI check cannot compare.
func readList(data cryptobyte.String, next func(*cryptobyte.String) (string, bool)) ([]string, error) {
	var list cryptobyte.String
	if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() || list.Empty() {
		return nil, errors.New("malformed list")
	}
	var out []string
	for !list.Empty() {
		v, ok := next(&list)
		if !ok {
			return nil, errors.New("malformed or disallowed entry")
		}
		out = append(out, v)
	}
	return out, nil
}
