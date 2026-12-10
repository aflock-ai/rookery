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
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
)

// The rendezvous (docs/design/planned/pushgate-compute/c6b.md C6b-D2). Each
// side reflects its link socket's public endpoint off the platform reflector
// and hands it to the platform, which passes it to the other side:
//
//   - the agent sends its endpoint with its grant request; the platform signs
//     it into the grant and answers with the node's endpoint (DialWorkspace);
//   - the node sends its endpoint with its grant long-poll and gets the grant
//     back, and punches toward the agent endpoint the grant's signature
//     covers (Puncher.Pulled) until that agent's connection arrives or the
//     grant expires.

// PunchInterval is how often a node sends a punch packet while it waits.
const PunchInterval = 200 * time.Millisecond

// Puncher is a node's punches: one per pulled grant, each toward the agent
// endpoint that grant names. Node verifies the grants; PC is the socket the
// node serves the link on, so the flow a punch opens is the link's flow.
type Puncher struct {
	PC       net.PacketConn
	Node     *workspacelink.Node
	Interval time.Duration // zero means PunchInterval

	mu   sync.Mutex
	live map[netip.AddrPort]*punch
}

type punch struct{ stop context.CancelFunc }

// Pulled verifies token, the grant the node's long-poll returned, and punches
// toward its agent endpoint until the agent's connection arrives (Serve), the
// grant expires, or ctx ends. A token that does not verify, is not for this
// node, or names no public agent endpoint sends nothing.
func (p *Puncher) Pulled(ctx context.Context, token string) error {
	if p.Node == nil || p.Node.Verifier == nil {
		return errors.New("quiclink: puncher has no node verifier")
	}
	g, err := p.Node.Verifier.Verify(ctx, token)
	if err != nil {
		return fmt.Errorf("%w: token not verified: %v", workspacelink.ErrGrant, err)
	}
	ep, err := p.Node.CheckPulled(g)
	if err != nil {
		return err
	}
	pctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	me := &punch{stop: cancel}
	p.mu.Lock()
	if p.live == nil {
		p.live = map[netip.AddrPort]*punch{}
	}
	if old := p.live[ep]; old != nil {
		old.stop()
	}
	p.live[ep] = me
	p.mu.Unlock()
	interval := p.Interval
	if interval <= 0 {
		interval = PunchInterval
	}
	go func() {
		Punch(pctx, p.PC, net.UDPAddrFromAddrPort(ep), interval)
		cancel()
		p.mu.Lock()
		// A later grant to the same endpoint replaced this entry; leave it.
		if p.live[ep] == me {
			delete(p.live, ep)
		}
		p.mu.Unlock()
	}()
	return nil
}

// arrived stops the punch toward addr: the peer there has connected.
func (p *Puncher) arrived(addr net.Addr) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return
	}
	ap := ua.AddrPort()
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.live[ap]; c != nil {
		c.stop()
		delete(p.live, ap)
	}
}

// punching reports how many punches are running, for tests.
func (p *Puncher) punching() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.live)
}

// Serve is quiclink.Serve on p.PC for p.Node, stopping each punch when a
// connection from its endpoint completes the handshake.
func (p *Puncher) Serve(ctx context.Context, id *Identity) error {
	return serve(ctx, p.PC, id, p.Node, p.arrived)
}

// Answer is what a grant request returns: the grant token, the node key
// digest the agent pins at the handshake, and the node's endpoint. The asker
// takes NodeKeyDigest from the grant after verifying its signature, never
// from an unsigned field.
type Answer struct {
	Token         string
	NodeKeyDigest string
	NodeEndpoint  string
}

// GrantRequest asks the platform for a grant, sending the agent's reflected
// endpoint.
type GrantRequest func(ctx context.Context, agentEndpoint netip.AddrPort) (Answer, error)

// DialWorkspace is the agent's side: reflect pc's public endpoint off
// reflector, ask for a grant with it, and dial the node at the endpoint the
// answer names, pinning the answer's node key digest. The node's endpoint is
// not signed; it needs no signature, because the handshake fails unless the
// peer proves the node key, but it must be public, so an answer cannot aim
// the agent inside its own network.
func DialWorkspace(ctx context.Context, pc net.PacketConn, reflector net.Addr, id *Identity, ask GrantRequest) (*Link, Answer, error) {
	mine, err := Reflect(ctx, pc, reflector)
	if err != nil {
		return nil, Answer{}, err
	}
	ans, err := ask(ctx, mine)
	if err != nil {
		return nil, Answer{}, err
	}
	ep, err := workspacelink.PublicEndpoint(ans.NodeEndpoint)
	if err != nil {
		return nil, Answer{}, fmt.Errorf("quiclink: node endpoint: %w", err)
	}
	l, err := Dial(ctx, pc, net.UDPAddrFromAddrPort(ep), id, ans.NodeKeyDigest)
	if err != nil {
		return nil, Answer{}, err
	}
	return l, ans, nil
}
