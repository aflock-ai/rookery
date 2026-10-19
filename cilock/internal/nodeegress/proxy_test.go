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
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// secret is in every refused name; it must never reach a log or report.
const secret = "exfil7f3a"

var publicIP = netip.MustParseAddr("93.184.216.34")

type harness struct {
	p        *Proxy
	addr     string
	logs     bytes.Buffer
	mu       sync.Mutex
	lookups  []string
	dialed   []string
	answer   []netip.Addr
	upstream func(net.Conn) // nil: the dial fails
	upAddr   string
	slowDNS  time.Duration // LookupNetIP answers after this, unless its context ends first
}

func newHarness(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	h := &harness{answer: []netip.Addr{publicIP}}
	up, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })
	h.upAddr = up.Addr().String()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			h.mu.Lock()
			f := h.upstream
			h.mu.Unlock()
			go func() { defer c.Close(); f(c) }()
		}
	}()
	cfg := Config{
		Allowlist: []nodeevidence.Endpoint{{Host: allowedHost, Port: 443}}, ListenerInode: 7,
		Resolver: h, Log: slog.New(slog.NewJSONHandler(&lockedWriter{h: h}, nil)),
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h.mu.Lock()
			h.dialed = append(h.dialed, addr)
			ok := h.upstream != nil
			h.mu.Unlock()
			if !ok {
				return nil, io.ErrUnexpectedEOF
			}
			return (&net.Dialer{}).DialContext(ctx, network, h.upAddr)
		},
	}
	if mod != nil {
		mod(&cfg)
	}
	h.p, err = New(cfg)
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	h.addr = ln.Addr().String()
	go func() { _ = h.p.Serve(ln) }()
	t.Cleanup(h.p.Close)
	return h
}

type bufConn struct {
	net.Conn
	r io.Reader
}

func (b bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

type lockedWriter struct{ h *harness }

func (w *lockedWriter) Write(b []byte) (int, error) {
	w.h.mu.Lock()
	defer w.h.mu.Unlock()
	return w.h.logs.Write(b)
}

func (h *harness) set(answer []netip.Addr, upstream func(net.Conn)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if answer != nil {
		h.answer = answer
	}
	h.upstream = upstream
}

// slotFree waits until no connection holds a proxy slot.
func (h *harness) slotFree(t *testing.T) {
	require.Eventually(t, func() bool { return len(h.p.sem) == 0 }, 5*time.Second, 5*time.Millisecond)
}

func (h *harness) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	h.mu.Lock()
	h.lookups = append(h.lookups, host)
	answer, delay := h.answer, h.slowDNS
	h.mu.Unlock()
	select {
	case <-time.After(delay):
		return answer, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// connect sends a CONNECT for authority and returns the status line.
func (h *harness) connect(t *testing.T, authority string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	c, err := net.Dial("tcp", h.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	_, err = io.WriteString(c, "CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	require.NoError(t, err)
	for line := ""; line != "\r\n"; {
		line, err = br.ReadString('\n')
		require.NoError(t, err)
	}
	return c, br, strings.TrimSpace(status)
}

// settle closes the proxy so every tunnel is recorded, then checks that no
// refused name reached the log or the report and returns the report.
func (h *harness) settle(t *testing.T) nodeevidence.LaunchEgress {
	t.Helper()
	h.p.Close()
	r := h.p.Report()
	js, err := json.Marshal(r)
	require.NoError(t, err)
	h.mu.Lock()
	defer h.mu.Unlock()
	require.NotContains(t, h.logs.String(), secret)
	require.NotContains(t, string(js), secret)
	return r
}

func refusedCounts(r nodeevidence.LaunchEgress) map[string]int64 {
	out := map[string]int64{}
	for _, x := range r.Refused {
		out[x.Reason] = x.Count
	}
	return out
}

func TestRefusesAuthorityBeforeAnyLookup(t *testing.T) {
	cases := []struct{ authority, status, reason string }{
		{secret + ".attacker.example:443", "403", nodeevidence.RefusedNotAllowlisted},
		{allowedHost + ":8443", "403", nodeevidence.RefusedNotAllowlisted},
		{"93.184.216.34:443", "400", nodeevidence.RefusedBadAuthority},
		{"[2606:2800:220:1::1]:443", "400", nodeevidence.RefusedBadAuthority},
		{allowedHost + ".:443", "400", nodeevidence.RefusedBadAuthority},
		{"API.anthropic.com:443", "400", nodeevidence.RefusedBadAuthority},
		{secret + "@" + allowedHost + ":443", "400", nodeevidence.RefusedBadAuthority},
		{allowedHost + ":0443", "400", nodeevidence.RefusedBadAuthority},
		{allowedHost, "400", nodeevidence.RefusedBadAuthority},
	}
	h := newHarness(t, nil)
	for _, tc := range cases {
		_, _, status := h.connect(t, tc.authority)
		require.Contains(t, status, " "+tc.status+" ", tc.authority)
	}
	c, err := net.Dial("tcp", h.addr)
	require.NoError(t, err)
	defer c.Close()
	_, _ = io.WriteString(c, "GET http://"+secret+".example/ HTTP/1.1\r\n\r\n")
	status, _ := bufio.NewReader(c).ReadString('\n')
	require.Contains(t, status, " 405 ")

	r := h.settle(t)
	require.Empty(t, h.lookups, "a refused name must never be resolved")
	require.Empty(t, h.dialed)
	require.Equal(t, map[string]int64{nodeevidence.RefusedNotAllowlisted: 2, nodeevidence.RefusedBadAuthority: 7,
		nodeevidence.RefusedNotConnect: 1}, refusedCounts(r))
	require.Empty(t, r.Endpoints)
}

func TestRefusesFirstRecordUnlessOneMatchingSNIWithoutECH(t *testing.T) {
	cases := map[string][]byte{
		nodeevidence.RefusedSNIMismatch: hello([]string{secret + ".attacker.example"}, nil),
		"no sni":                        hello(nil, []string{"h2"}),
		nodeevidence.RefusedECH:         hello([]string{allowedHost}, nil, extECH),
		nodeevidence.RefusedNotTLS:      []byte("GET / HTTP/1.1\r\nHost: " + allowedHost + "\r\n\r\n"),
	}
	h := newHarness(t, nil)
	for name, first := range cases {
		c, _, status := h.connect(t, allowedHost+":443")
		require.Contains(t, status, " 200 ", name)
		_, _ = c.Write(first)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := c.Read(make([]byte, 1))
		require.Error(t, err, "%s: tunnel must close", name)
	}
	r := h.settle(t)
	require.Empty(t, h.lookups)
	require.Empty(t, h.dialed)
	require.Equal(t, map[string]int64{nodeevidence.RefusedSNIMismatch: 2, nodeevidence.RefusedECH: 1,
		nodeevidence.RefusedNotTLS: 1}, refusedCounts(r))
}

func selfSigned(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{allowedHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestTunnelsRealTLSAndCountsIt(t *testing.T) {
	cert := selfSigned(t)
	h := newHarness(t, nil)
	h.set([]netip.Addr{netip.MustParseAddr("10.0.0.9"), netip.MustParseAddr("::ffff:169.254.169.254"), publicIP}, func(c net.Conn) {
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
		line, _ := bufio.NewReader(s).ReadString('\n')
		_, _ = io.WriteString(s, "pong:"+line)
		_ = s.Close()
	})
	c, br, status := h.connect(t, allowedHost+":443")
	require.Contains(t, status, " 200 ")
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	tc := tls.Client(bufConn{c, br}, &tls.Config{ServerName: allowedHost, RootCAs: pool, NextProtos: []string{"h2", "x-" + secret}})
	_, err := io.WriteString(tc, "ping\n")
	require.NoError(t, err)
	got, err := io.ReadAll(tc)
	require.NoError(t, err)
	require.Equal(t, "pong:ping\n", string(got))

	r := h.settle(t)
	require.Equal(t, []string{"93.184.216.34:443"}, h.dialed, "only the public address is dialed")
	require.Len(t, r.Connections, 1)
	conn := r.Connections[0]
	require.Equal(t, [2]any{allowedHost, 443}, [2]any{conn.Host, conn.Port})
	require.Equal(t, []string{nodeevidence.ALPNH2, nodeevidence.ALPNOther}, conn.ALPN)
	require.Positive(t, conn.BytesUp)
	require.Positive(t, conn.BytesDown)
	require.Len(t, r.Endpoints, 1)
	// open_ms comes from the monotonic clock and the times from the wall
	// clock, so the two may differ by the rounding of one millisecond.
	require.InDelta(t, conn.ClosedAt.Sub(conn.OpenedAt).Milliseconds(), r.Endpoints[0].OpenMS, 1)
	r.Endpoints[0].OpenMS = 0
	require.Equal(t, []nodeevidence.EgressEndpoint{{Host: allowedHost, Port: 443, Connections: 1,
		BytesUp: conn.BytesUp, BytesDown: conn.BytesDown, FirstAt: conn.OpenedAt, LastAt: conn.ClosedAt}}, r.Endpoints)
	require.Equal(t, nodeevidence.AllowlistSHA256([]nodeevidence.Endpoint{{Host: allowedHost, Port: 443}}), r.ProxyAllowlistSHA256)
	require.Empty(t, r.Refused)
}

func TestSlowClientsLoseTheirSlotAndHalfCloseIsKept(t *testing.T) {
	h := newHarness(t, func(c *Config) {
		c.MaxConns, c.HandshakeTimeout = 1, 150*time.Millisecond
	})
	closedWithin := func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err := io.Copy(io.Discard, c)
		require.NoError(t, err, "the proxy, not the test deadline, must close it")
	}
	// Slowloris: half a request line, then nothing. While it holds the only
	// slot a second client is turned away; once it times out the slot frees.
	slow, err := net.Dial("tcp", h.addr)
	require.NoError(t, err)
	_, _ = io.WriteString(slow, "CONNECT api.anth")
	extra, err := net.Dial("tcp", h.addr)
	require.NoError(t, err)
	closedWithin(extra)
	closedWithin(slow)
	h.slotFree(t)
	// A tunnel granted but never sent a ClientHello is closed too.
	c, _, _ := h.connect(t, allowedHost+":443")
	closedWithin(c)
	h.slotFree(t)

	// Half-open: the client shuts its write side after the hello; the
	// upstream still answers and the client still reads it.
	h.set(nil, func(c net.Conn) {
		_, _ = io.Copy(io.Discard, c)
		_, _ = io.WriteString(c, "pong")
	})
	c, br, _ := h.connect(t, allowedHost+":443")
	hl := hello([]string{allowedHost}, nil)
	_, _ = c.Write(hl)
	require.NoError(t, c.(*net.TCPConn).CloseWrite())
	got, err := io.ReadAll(br)
	require.NoError(t, err)
	require.Equal(t, "pong", string(got))

	r := h.settle(t)
	require.Equal(t, map[string]int64{nodeevidence.RefusedConnectionLimit: 1, nodeevidence.RefusedNotConnect: 1,
		nodeevidence.RefusedNotTLS: 1}, refusedCounts(r))
	require.Len(t, r.Connections, 1)
	require.Equal(t, int64(len(hl)), r.Connections[0].BytesUp)
	require.Equal(t, int64(4), r.Connections[0].BytesDown)
}

// The handshake budget is one absolute deadline from accept: a client that
// spends most of it before its hello leaves resolve and dial only the rest,
// not a fresh budget of their own.
func TestHandshakeIsOneDeadlineAcrossHelloAndResolve(t *testing.T) {
	const budget = 400 * time.Millisecond
	h := newHarness(t, func(c *Config) { c.HandshakeTimeout = budget })
	h.set(nil, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	h.mu.Lock()
	h.slowDNS = budget / 2 // fits a fresh budget, not what is left of this one
	h.mu.Unlock()
	start := time.Now()
	c, _, status := h.connect(t, allowedHost+":443")
	require.Contains(t, status, " 200 ")
	time.Sleep(budget * 3 / 4)
	_, _ = c.Write(hello([]string{allowedHost}, nil))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.Copy(io.Discard, c)
	require.NoError(t, err, "the proxy closes the tunnel")
	require.Less(t, time.Since(start), budget*3/2, "closed at the one deadline, not a second budget later")
	r := h.settle(t)
	require.Empty(t, h.dialed)
	require.Equal(t, map[string]int64{nodeevidence.RefusedResolveFailed: 1}, refusedCounts(r))
}

// Close waits for the accept loop as well as the handlers, so nothing it
// counts (a connection-limit refusal included) can change the report after
// Close returns.
func TestCloseReturnsOnlyAfterServe(t *testing.T) {
	l := &stepListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	p, err := New(Config{Allowlist: []nodeevidence.Endpoint{{Host: allowedHost, Port: 443}}, Resolver: fixedResolver{},
		Dial: func(context.Context, string, string) (net.Conn, error) { return nil, io.EOF },
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)), MaxConns: 1})
	require.NoError(t, err)
	go func() { _ = p.Serve(l) }()
	_, held := net.Pipe()
	l.conns <- held // takes the one slot and waits in its handshake
	require.Eventually(t, func() bool { return l.calls.Load() == 2 }, 5*time.Second, time.Millisecond)

	// Accept #2 has "returned" a connection the loop has not counted yet.
	closed := make(chan struct{})
	go func() { p.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while the accept loop still held a connection to count")
	case <-time.After(200 * time.Millisecond):
	}
	_, late := net.Pipe()
	l.conns <- late
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close never returned")
	}
}

// stepListener hands out the connections the test sends. Its second Accept
// ignores Close, standing in for an accept the kernel completed just before
// the listener closed; later ones return net.ErrClosed once closed.
type stepListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
	calls  atomic.Int32
}

func (l *stepListener) Accept() (net.Conn, error) {
	if l.calls.Add(1) <= 2 {
		return <-l.conns, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *stepListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *stepListener) Addr() net.Addr { return &net.TCPAddr{} }
