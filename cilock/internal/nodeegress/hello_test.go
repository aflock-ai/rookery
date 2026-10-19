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

package nodeegress

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/cryptobyte"
)

const allowedHost = "api.anthropic.com"

// hello builds one ClientHello record with the given server names, ALPN
// list and extra empty extensions; nil leaves an extension out.
func hello(names, alpn []string, extra ...uint16) []byte {
	var b cryptobyte.Builder
	b.AddUint8(recordHandshake)
	b.AddUint16(0x0301)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(handshakeHello)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x0303)
			b.AddBytes(make([]byte, 32))
			b.AddUint8(0)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x1301) })
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				ext := func(typ uint16, items []string, entry func(*cryptobyte.Builder, string)) {
					if items == nil {
						return
					}
					b.AddUint16(typ)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							for _, s := range items {
								entry(b, s)
							}
						})
					})
				}
				ext(extServerName, names, func(b *cryptobyte.Builder, n string) {
					b.AddUint8(0)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(n)) })
				})
				ext(extALPN, alpn, func(b *cryptobyte.Builder, p string) {
					b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(p)) })
				})
				for _, e := range extra {
					b.AddUint16(e)
					b.AddUint16(0)
				}
			})
		})
	})
	return b.BytesOrPanic()
}

func TestReadClientHelloFromARealClient(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: allowedHost, NextProtos: []string{"h2", "http/1.1"}}).Handshake()
	}()
	rec, ch, err := readClientHello(b)
	require.NoError(t, err)
	require.Equal(t, []string{allowedHost}, ch.sni)
	require.Equal(t, []string{"h2", "http/1.1"}, ch.alpn)
	require.False(t, ch.ech)
	require.Equal(t, len(rec)-5, int(rec[3])<<8|int(rec[4]), "the whole record is returned for forwarding")
}

func TestReadClientHelloRefusesAnythingButOneWholeHello(t *testing.T) {
	ok := hello([]string{allowedHost}, []string{"h2", "x"})
	_, ch, err := readClientHello(bytes.NewReader(ok))
	require.NoError(t, err)
	require.Equal(t, clientHello{sni: []string{allowedHost}, alpn: []string{"h2", "x"}}, ch)

	_, ch, err = readClientHello(bytes.NewReader(hello([]string{allowedHost}, nil, extECH)))
	require.NoError(t, err)
	require.True(t, ch.ech, "ECH is reported so the proxy can refuse it")
	_, ch, err = readClientHello(bytes.NewReader(hello([]string{"a.example", allowedHost}, nil)))
	require.NoError(t, err)
	require.Len(t, ch.sni, 2, "every name is returned, so two names cannot hide behind the first")

	trailing := append([]byte{}, ok...)
	trailing[4]++
	trailing = append(trailing, 0)
	bad := map[string][]byte{
		"plain http":          []byte("GET / HTTP/1.1\r\n\r\n"),
		"alert record":        append([]byte{0x15}, ok[1:]...),
		"empty record":        {0x16, 3, 1, 0, 0},
		"oversized record":    {0x16, 3, 1, 0x40, 0x01},
		"truncated record":    ok[:len(ok)-1],
		"bytes after hello":   trailing,
		"repeated extension":  hello([]string{allowedHost}, nil, 0x1234, 0x1234),
		"empty alpn entry":    hello([]string{allowedHost}, []string{""}),
		"empty name list":     hello([]string{}, nil),
		"ssl3 record version": append([]byte{0x16, 3, 0}, ok[3:]...),
	}
	for name, b := range bad {
		_, _, err := readClientHello(bytes.NewReader(b))
		require.Error(t, err, name)
	}
}
