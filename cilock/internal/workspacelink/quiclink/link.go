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
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
)

const (
	maxConns       = 16
	handshakeLimit = 10 * time.Second
)

func quicConfig(idle time.Duration) *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:  handshakeLimit,
		MaxIdleTimeout:        idle,
		KeepAlivePeriod:       idle / 3,
		MaxIncomingStreams:    1,
		MaxIncomingUniStreams: -1,
	}
}

// tlsConfig is the one TLS configuration both ends use. crypto/tls has no knob
// for signature schemes; the ML-DSA-65 requirement is the certificate check
// (peerDigest) together with each end presenting only an ML-DSA-65 key, which
// leaves ML-DSA-65 the only scheme that can sign the handshake.
func tlsConfig(id *Identity, verify func(digest string) error) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{id.Cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: Groups,
		NextProtos:       []string{ALPN},
		ClientAuth:       tls.RequireAnyClientCert,
		// Peers are bare self-signed certificates, so the chain check cannot
		// say anything; VerifyConnection below is the whole trust decision.
		// It runs on every handshake, which a resumed one included, and
		// tickets are off as well.
		InsecureSkipVerify:     true, //nolint:gosec // replaced by VerifyConnection, which pins the peer's key
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			raw := make([][]byte, len(cs.PeerCertificates))
			for i, c := range cs.PeerCertificates {
				raw[i] = c.Raw
			}
			d, err := peerDigest(raw)
			if err != nil {
				return err
			}
			return verify(d)
		},
	}
}

// Serve accepts links on pc until ctx ends and serves each one with n. It
// refuses a node that has nowhere to remember used grants or whose certificate
// key is not the one n names, and a peer whose handshake does not pass. The
// caller owns pc and closes it after Serve returns. Nothing listens in the
// steady state: pc is a socket the node has punched outward from (see the
// design, 4.6), never an open inbound port.
func Serve(ctx context.Context, pc net.PacketConn, id *Identity, n *workspacelink.Node) error {
	return serve(ctx, pc, id, n, nil)
}

// serve is Serve, calling accepted, when set, with the address of each
// connection whose handshake completed.
func serve(ctx context.Context, pc net.PacketConn, id *Identity, n *workspacelink.Node, accepted func(net.Addr)) error {
	if n.GrantLog == "" {
		return errors.New("quiclink: node has no GrantLog; a restart would forget used grants")
	}
	// The digest comes from the certificate the handshake will present, not
	// from id.Digest, so the TLS identity and the grant check name one key.
	have, err := peerDigest(id.Cert.Certificate)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNodeKey, err)
	}
	if have != n.NodeKeyDigest {
		return fmt.Errorf("%w: certificate key is %s, the node is configured as %q", ErrNodeKey, have, n.NodeKeyDigest)
	}
	// A connection takes its slot when its first Initial arrives, before the
	// node does any handshake work, and holds it until the connection ends
	// (quic-go cancels this context then, a failed or timed-out handshake
	// included). With every slot taken, a new connection is refused outright.
	slots := make(chan struct{}, maxConns)
	admit := func(cctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
		select {
		case slots <- struct{}{}:
			context.AfterFunc(cctx, func() { <-slots })
			return cctx, nil
		default:
			return nil, errors.New("busy")
		}
	}
	tr := &quic.Transport{Conn: pc, VerifySourceAddress: func(net.Addr) bool { return true }, ConnContext: admit}
	defer func() { _ = tr.Close() }()
	l, err := tr.Listen(tlsConfig(id, func(string) error { return nil }), quicConfig(idleOf(n)))
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }()
	for {
		c, err := l.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if accepted != nil {
			accepted(c.RemoteAddr())
		}
		go handle(ctx, c, n)
	}
}

func idleOf(n *workspacelink.Node) time.Duration {
	if n.IdleTimeout > 0 {
		return n.IdleTimeout
	}
	return workspacelink.StandardIdleTimeout
}

func handle(ctx context.Context, c *quic.Conn, n *workspacelink.Node) {
	defer func() { _ = c.CloseWithError(0, "") }()
	idle := idleOf(n)
	actx, cancel := context.WithTimeout(ctx, idle)
	st, err := c.AcceptStream(actx)
	cancel()
	if err != nil {
		return // never opened a stream: dropped at the deadline
	}
	state := c.ConnectionState().TLS
	if len(state.PeerCertificates) != 1 {
		return
	}
	peer, err := peerDigest([][]byte{state.PeerCertificates[0].Raw})
	if err != nil {
		return
	}
	_ = n.ServePeer(ctx, st, peer)
	_ = st.Close()
	// Let the peer read the last frame (a refusal, the results) before the
	// connection goes: it closes first, or the idle period ends.
	select {
	case <-c.Context().Done():
	case <-time.After(idle):
	case <-ctx.Done():
	}
}

// Link is the agent's end: one QUIC connection and its one stream, which is
// what workspacelink's frames travel on.
type Link struct {
	Stream *quic.Stream
	conn   *quic.Conn
	tr     *quic.Transport
}

// ErrNodeKey means a node's key is not the one named: at Dial, the node on the
// other end did not hold the key the grant names; at Serve, the node's own
// certificate does not hold the key its configuration names.
var ErrNodeKey = errors.New("quiclink: node key is not the one the grant names")

// Dial connects to the node at remote over pc, which must be the socket the
// node's punch packets were exchanged with. nodeDigest is the node key digest
// from the grant; the handshake fails unless the node proves that key. id is
// the agent's key, whose digest the grant names.
func Dial(ctx context.Context, pc net.PacketConn, remote net.Addr, id *Identity, nodeDigest string) (*Link, error) {
	tr := &quic.Transport{Conn: pc}
	conf := tlsConfig(id, func(d string) error {
		if subtle.ConstantTimeCompare([]byte(d), []byte(nodeDigest)) != 1 {
			return fmt.Errorf("%w: got %s", ErrNodeKey, d)
		}
		return nil
	})
	c, err := tr.Dial(ctx, remote, conf, quicConfig(workspacelink.StandardIdleTimeout))
	if err != nil {
		_ = tr.Close()
		return nil, err
	}
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		_ = c.CloseWithError(1, "")
		_ = tr.Close()
		return nil, err
	}
	return &Link{Stream: st, conn: c, tr: tr}, nil
}

// Close ends the connection. The socket stays the caller's.
func (l *Link) Close() error {
	err := l.conn.CloseWithError(0, "")
	_ = l.tr.Close()
	return err
}

// State is what the handshake agreed, for a test or a log line.
func (l *Link) State() tls.ConnectionState { return l.conn.ConnectionState().TLS }
