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
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
)

// recorder is a socket that remembers where every packet went, and sends it
// on only when forward is set.
type recorder struct {
	net.PacketConn
	forward bool
	mu      sync.Mutex
	to      []string
}

func (r *recorder) WriteTo(b []byte, addr net.Addr) (int, error) {
	r.mu.Lock()
	r.to = append(r.to, addr.String())
	r.mu.Unlock()
	if r.forward {
		return r.PacketConn.WriteTo(b, addr)
	}
	return len(b), nil
}

func (r *recorder) sent() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.to...)
}

// verifier maps the token "signed" to its grant and refuses any other, as a
// signature check refuses a forged token.
type verifier struct{ g workspacelink.Grant }

func (v verifier) Verify(_ context.Context, tok string) (workspacelink.Grant, error) {
	if tok != "signed" {
		return workspacelink.Grant{}, errors.New("signature does not verify")
	}
	return v.g, nil
}

const agentEP = "203.0.113.9:40000"

func pulledRig(t *testing.T, edit func(*workspacelink.Grant)) (*Puncher, *recorder) {
	t.Helper()
	g := workspacelink.Grant{
		ID: "g1", WorkspaceID: wsID, NodeKeyDigest: strings.Repeat("d", 64), AgentKeyDigest: strings.Repeat("e", 64),
		Sha: strings.Repeat("a", 40), Step: "test", ExpiresAt: time.Now().Add(time.Minute), AgentEndpoint: agentEP,
	}
	if edit != nil {
		edit(&g)
	}
	rec := &recorder{PacketConn: udp(t)}
	n := &workspacelink.Node{WorkspaceID: wsID, NodeKeyDigest: strings.Repeat("d", 64), Verifier: verifier{g}}
	return &Puncher{PC: rec, Node: n, Interval: 5 * time.Millisecond}, rec
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A pulled grant starts a punch toward the endpoint its signature covers,
// and the agent's connection from there stops it.
func TestPulledGrantPunchesTheSignedEndpointUntilTheAgentArrives(t *testing.T) {
	p, rec := pulledRig(t, nil)
	if err := p.Pulled(context.Background(), "signed"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "two punches", func() bool { return len(rec.sent()) >= 2 })
	for _, to := range rec.sent() {
		if to != agentEP {
			t.Fatalf("punched %s, the grant names %s", to, agentEP)
		}
	}
	p.arrived(net.UDPAddrFromAddrPort(netip.MustParseAddrPort(agentEP)))
	if p.punching() != 0 {
		t.Fatal("the punch outlived the agent's arrival")
	}
	n := len(rec.sent())
	time.Sleep(50 * time.Millisecond)
	if got := len(rec.sent()); got > n+1 {
		t.Fatalf("%d punches after the agent arrived", got-n)
	}
}

// Every refusal is decided before the first packet: a forged token, a grant
// for another node, one naming no agent key, and one whose endpoint would aim
// the node at its metadata service, its VPC or nowhere.
func TestPulledGrantThatFailsSendsNothing(t *testing.T) {
	cases := map[string]struct {
		token string
		edit  func(*workspacelink.Grant)
	}{
		"forged token":      {"forged", nil},
		"other workspace":   {"signed", func(g *workspacelink.Grant) { g.WorkspaceID = "ws-2" }},
		"other node key":    {"signed", func(g *workspacelink.Grant) { g.NodeKeyDigest = strings.Repeat("f", 64) }},
		"no agent key":      {"signed", func(g *workspacelink.Grant) { g.AgentKeyDigest = "" }},
		"expired":           {"signed", func(g *workspacelink.Grant) { g.ExpiresAt = time.Now().Add(-time.Second) }},
		"no endpoint":       {"signed", func(g *workspacelink.Grant) { g.AgentEndpoint = "" }},
		"metadata service":  {"signed", func(g *workspacelink.Grant) { g.AgentEndpoint = "169.254.169.254:80" }},
		"vpc address":       {"signed", func(g *workspacelink.Grant) { g.AgentEndpoint = "10.0.1.7:22" }},
		"loopback":          {"signed", func(g *workspacelink.Grant) { g.AgentEndpoint = "127.0.0.1:3478" }},
		"a name":            {"signed", func(g *workspacelink.Grant) { g.AgentEndpoint = "evil.example:443" }},
		"port zero":         {"signed", func(g *workspacelink.Grant) { g.AgentEndpoint = "203.0.113.9:0" }},
		"mapped v4 in v6":   {"signed", func(g *workspacelink.Grant) { g.AgentEndpoint = "[::ffff:10.0.0.1]:80" }},
		"carrier nat space": {"signed", func(g *workspacelink.Grant) { g.AgentEndpoint = "100.64.0.1:443" }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p, rec := pulledRig(t, c.edit)
			if err := p.Pulled(context.Background(), c.token); err == nil {
				t.Fatal("accepted")
			}
			time.Sleep(20 * time.Millisecond)
			if s := rec.sent(); len(s) != 0 || p.punching() != 0 {
				t.Fatalf("sent %v", s)
			}
		})
	}
}

func TestPunchStopsWhenTheGrantExpires(t *testing.T) {
	p, rec := pulledRig(t, func(g *workspacelink.Grant) { g.ExpiresAt = time.Now().Add(100 * time.Millisecond) })
	if err := p.Pulled(context.Background(), "signed"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the punch to end at expiry", func() bool { return p.punching() == 0 })
	n := len(rec.sent())
	time.Sleep(50 * time.Millisecond)
	if len(rec.sent()) != n {
		t.Fatal("punching after the grant expired")
	}
}

// The node's Serve reports each connection's address once its handshake
// completes, which is what stops that endpoint's punch.
func TestServeReportsTheConnectingAgent(t *testing.T) {
	nid, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	aid, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	node := &workspacelink.Node{WorkspaceID: wsID, NodeKeyDigest: nid.Digest, RepoDir: t.TempDir(),
		IdleTimeout: 300 * time.Millisecond, GrantLog: filepath.Join(t.TempDir(), "used")}
	npc, apc := udp(t), udp(t)
	got := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = serve(ctx, npc, nid, node, func(a net.Addr) { got <- a.String() }); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dcancel()
	l, err := Dial(dctx, apc, npc.LocalAddr(), aid, nid.Digest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	select {
	case a := <-got:
		if a != apc.LocalAddr().String() {
			t.Fatalf("reported %s, the agent is %s", a, apc.LocalAddr())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no connection reported")
	}
}

// The agent sends the endpoint it reflected and dials only a public node
// endpoint: an answer naming a private address is refused before any QUIC
// packet leaves.
func TestDialWorkspaceSendsItsReflectionAndRefusesAPrivateNode(t *testing.T) {
	refl := reflector(t)
	pc := &recorder{PacketConn: udp(t), forward: true}
	aid, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var asked netip.AddrPort
	ask := func(_ context.Context, ep netip.AddrPort) (Answer, error) {
		asked = ep
		return Answer{Token: "tok", NodeKeyDigest: strings.Repeat("d", 64), NodeEndpoint: "10.0.0.5:4433"}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := DialWorkspace(ctx, pc, refl, aid, ask); err == nil {
		t.Fatal("dialed a private node endpoint")
	}
	if asked.String() != pc.LocalAddr().String() {
		t.Fatalf("asked with %s, the socket reflects as %s", asked, pc.LocalAddr())
	}
	for _, to := range pc.sent() {
		if to != refl.String() {
			t.Fatalf("a packet went to %s; only the reflector may be asked", to)
		}
	}
}
