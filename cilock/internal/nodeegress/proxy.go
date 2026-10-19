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
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// What a zero Config field means. The connection cap is systemd-socket-proxyd's.
const (
	fallbackMaxConns         = 256
	fallbackHandshakeTimeout = 10 * time.Second
	fallbackIdleTimeout      = 5 * time.Minute
	maxHeaderBytes           = 8 << 10
)

// Config is one launch's proxy. Allowlist must come from ParseAllowlist.
type Config struct {
	Allowlist        []nodeevidence.Endpoint
	ListenerInode    uint64
	Resolver         Resolver
	Dial             DialFunc
	Log              *slog.Logger
	MaxConns         int
	HandshakeTimeout time.Duration // bounds the CONNECT header, the ClientHello and resolve plus dial
	IdleTimeout      time.Duration // a tunnel quiet both ways this long is closed
}

// Proxy enforces one allowlist and keeps the ledger of what it allowed.
type Proxy struct {
	cfg     Config
	allowed map[string]int
	sem     chan struct{}
	ledger  *ledger
	wg      sync.WaitGroup

	mu     sync.Mutex
	ln     net.Listener
	closed bool
	conns  map[net.Conn]struct{}
}

// New validates cfg and fills its defaults.
func New(cfg Config) (*Proxy, error) {
	if len(cfg.Allowlist) == 0 || cfg.Resolver == nil || cfg.Dial == nil || cfg.Log == nil {
		return nil, errors.New("egress proxy: allowlist, resolver, dialer and log are required")
	}
	if parsed, err := nodeevidence.ParseAllowlist(nodeevidence.RenderAllowlist(cfg.Allowlist)); err != nil || !slices.Equal(parsed, cfg.Allowlist) {
		return nil, errors.New("egress proxy: allowlist is not a parsed allowlist")
	}
	cfg.MaxConns = orFallback(cfg.MaxConns, fallbackMaxConns)
	cfg.HandshakeTimeout = orFallback(cfg.HandshakeTimeout, fallbackHandshakeTimeout)
	cfg.IdleTimeout = orFallback(cfg.IdleTimeout, fallbackIdleTimeout)
	p := &Proxy{cfg: cfg, allowed: map[string]int{}, sem: make(chan struct{}, cfg.MaxConns),
		ledger: newLedger(cfg.Allowlist, cfg.ListenerInode), conns: map[net.Conn]struct{}{}}
	for i, e := range cfg.Allowlist {
		p.allowed[e.String()] = i
	}
	return p, nil
}

func orFallback[T int | time.Duration](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

// Report is the launch-egress/v1 body as of now; after Close it is final.
func (p *Proxy) Report() nodeevidence.LaunchEgress { return p.ledger.report() }

// Serve accepts on ln until Close. Past MaxConns a connection is closed
// unanswered and counted, so a flood cannot grow goroutines or memory.
func (p *Proxy) Serve(ln net.Listener) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = ln.Close() // Close came first: the listener it never saw is still this proxy's to close
		return net.ErrClosed
	}
	p.ln = ln
	p.wg.Add(1) // Close waits for this loop too, so a refusal it is counting lands before Close returns
	p.mu.Unlock()
	defer p.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		select {
		case p.sem <- struct{}{}:
			if !p.track(c) {
				_ = c.Close()
				<-p.sem
				continue
			}
			go func() {
				defer p.wg.Done()
				defer func() { <-p.sem }()
				defer p.untrack(c)
				p.handle(c)
			}()
		default:
			p.refuse(nodeevidence.RefusedConnectionLimit)
			_ = c.Close()
		}
	}
}

func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	p.wg.Add(1)
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.conns, c)
}

// Close stops accepting and closes every client connection, which ends its
// tunnel both ways, then waits until each tunnel is in the ledger.
func (p *Proxy) Close() {
	p.mu.Lock()
	p.closed = true
	if p.ln != nil {
		_ = p.ln.Close()
	}
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *Proxy) refuse(reason string) {
	p.ledger.refuse(reason)
	p.cfg.Log.Info("cilock egress: refused", "reason", reason)
}

var refusalStatus = map[string]string{
	nodeevidence.RefusedNotConnect:     "405 Method Not Allowed",
	nodeevidence.RefusedBadAuthority:   "400 Bad Request",
	nodeevidence.RefusedNotAllowlisted: "403 Forbidden",
}

func (p *Proxy) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	deadline := time.Now().Add(p.cfg.HandshakeTimeout) // one budget for header, hello, resolve and dial
	_ = c.SetDeadline(deadline)
	br := bufio.NewReaderSize(c, maxHeaderBytes)
	idx, reason := p.readConnect(br)
	if reason != "" {
		p.refuse(reason)
		_, _ = io.WriteString(c, "HTTP/1.1 "+refusalStatus[reason]+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	ep := p.cfg.Allowlist[idx]
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	first, hello, err := readClientHello(br)
	switch {
	case err != nil:
		reason = nodeevidence.RefusedNotTLS
	case hello.ech:
		reason = nodeevidence.RefusedECH
	case len(hello.sni) != 1 || hello.sni[0] != ep.Host:
		reason = nodeevidence.RefusedSNIMismatch
	}
	if reason != "" {
		p.refuse(reason)
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	up, reason := dialPublic(ctx, p.cfg.Resolver, p.cfg.Dial, ep)
	cancel()
	if reason != "" {
		p.refuse(reason)
		return
	}
	defer func() { _ = up.Close() }()
	_ = c.SetDeadline(time.Time{})
	t := p.ledger.open(idx, hello.alpn)
	t.run(c, br, up, first, p.cfg.IdleTimeout)
	p.ledger.finish(t)
}

// readConnect reads the CONNECT header, at most maxHeaderBytes, and returns
// the allowlist index of its authority. Header fields are read and ignored.
func (p *Proxy) readConnect(br *bufio.Reader) (int, string) {
	var first string
	for n, total := 0, 0; ; n++ {
		line, err := br.ReadSlice('\n')
		total += len(line)
		if err != nil || total > maxHeaderBytes {
			return 0, nodeevidence.RefusedNotConnect
		}
		if n == 0 {
			first = string(line)
		} else if string(line) == "\r\n" {
			break
		}
	}
	parts := strings.Split(strings.TrimSuffix(first, "\r\n"), " ")
	if len(parts) != 3 || parts[0] != "CONNECT" || (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") {
		return 0, nodeevidence.RefusedNotConnect
	}
	// A canonical allowlist line is exactly one valid host:port, so the
	// shared parser refuses IP literals, brackets, userinfo, a trailing dot,
	// upper case and non-canonical ports here.
	eps, err := nodeevidence.ParseAllowlist([]byte(parts[1] + "\n"))
	if err != nil || len(eps) != 1 {
		return 0, nodeevidence.RefusedBadAuthority
	}
	idx, ok := p.allowed[eps[0].String()]
	if !ok {
		return 0, nodeevidence.RefusedNotAllowlisted
	}
	return idx, ""
}
