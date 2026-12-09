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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
)

const wsID = "ws-1"

// Verify makes the rig the node's grant verifier: the one token "tok" maps to
// r.grant, which a test may change while the node is serving.
func (r *rig) Verify(_ context.Context, tok string) (workspacelink.Grant, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if tok != "tok" {
		return workspacelink.Grant{}, errors.New("bad signature")
	}
	return r.grant, nil
}

func (r *rig) setGrant(f func(*workspacelink.Grant)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(&r.grant)
}

// rig is a node serving on a loopback socket and the identities around it.
type rig struct {
	node  *workspacelink.Node
	nid   *Identity
	aid   *Identity
	addr  net.Addr
	log   string
	stop  func()
	grant workspacelink.Grant
	mu    sync.Mutex
}

func udp(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func newRig(t *testing.T) *rig {
	t.Helper()
	nid, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	aid, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{nid: nid, aid: aid, log: filepath.Join(t.TempDir(), "used-grants")}
	r.grant = workspacelink.Grant{
		ID: "g1", WorkspaceID: wsID, NodeKeyDigest: nid.Digest, AgentKeyDigest: aid.Digest,
		Sha: strings.Repeat("a", 40), Step: "test", ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	r.start(t)
	return r
}

// start brings up a node serving r.log with a fresh Node, so nothing but that
// file carries over from an earlier start.
func (r *rig) start(t *testing.T) {
	t.Helper()
	repo := t.TempDir()
	if out, err := exec.Command("git", "-C", repo, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	r.node = &workspacelink.Node{
		WorkspaceID: wsID, NodeKeyDigest: r.nid.Digest, RepoDir: repo, TmpDir: t.TempDir(),
		Verifier:    r,
		IdleTimeout: 300 * time.Millisecond, GrantLog: r.log,
	}
	pc := udp(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = Serve(ctx, pc, r.nid, r.node); close(done) }()
	r.stop = func() { cancel(); <-done }
	t.Cleanup(r.stop)
	r.addr = pc.LocalAddr()
}

// offer dials, sends the Offer and returns the node's first frame.
func (r *rig) offer(t *testing.T, id *Identity, digest, tok string) (workspacelink.Type, []byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := Dial(ctx, udp(t), r.addr, id, digest)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = l.Close() }()
	if err := workspacelink.WriteFrame(l.Stream, workspacelink.StandardLimits, workspacelink.TypeOffer, []byte(tok)); err != nil {
		return 0, nil, err
	}
	h, err := workspacelink.ReadHeader(l.Stream, workspacelink.StandardLimits)
	if err != nil {
		return 0, nil, err
	}
	p, err := workspacelink.ReadPayload(l.Stream, h)
	return h.Type, p, err
}

func wantRefusal(t *testing.T, typ workspacelink.Type, p []byte, err error, code, contains string) {
	t.Helper()
	if err != nil {
		t.Fatalf("link error %v, want a %s refusal", err, code)
	}
	var ref workspacelink.Refusal
	if typ != workspacelink.TypeRefusal || json.Unmarshal(p, &ref) != nil || ref.Code != code || !strings.Contains(ref.Message, contains) {
		t.Fatalf("got frame %s %q, want refusal %s containing %q", typ, p, code, contains)
	}
}

func TestHandshakeIsPostQuantumAndTheGrantIsAccepted(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := Dial(ctx, udp(t), r.addr, r.aid, r.nid.Digest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	st := l.State()
	if st.Version != tls.VersionTLS13 || (st.CurveID != tls.SecP384r1MLKEM1024 && st.CurveID != tls.MLKEM1024) {
		t.Fatalf("negotiated version %#x group %v", st.Version, st.CurveID)
	}
	if err := workspacelink.WriteFrame(l.Stream, workspacelink.StandardLimits, workspacelink.TypeOffer, []byte("tok")); err != nil {
		t.Fatal(err)
	}
	h, err := workspacelink.ReadHeader(l.Stream, workspacelink.StandardLimits)
	if err != nil || h.Type != workspacelink.TypeAck {
		t.Fatalf("header %+v err %v, want an ack", h, err)
	}
}

func TestClassicalAndWrongGroupsAreRefused(t *testing.T) {
	r := newRig(t)
	for name, groups := range map[string][]tls.CurveID{
		"x25519 only":                {tls.X25519},
		"p256 only":                  {tls.CurveP256},
		"the 768 hybrid, not 1024":   {tls.X25519MLKEM768},
		"p256 hybrid":                {tls.SecP256r1MLKEM768},
		"classical first then allow": {tls.X25519, tls.CurveP384},
	} {
		if err := rawDial(t, r, r.aid.Cert, groups); err == nil {
			t.Errorf("%s: handshake succeeded", name)
		}
	}
	if err := rawDial(t, r, r.aid.Cert, Groups); err != nil {
		t.Fatalf("control: the allowed groups were refused: %v", err)
	}
}

func TestClassicalCertificateIsRefused(t *testing.T) {
	r := newRig(t)
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	classical := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	if err := rawDial(t, r, classical, Groups); err == nil {
		t.Fatal("a P-384 client certificate was accepted")
	}
	// And a node that holds a classical key cannot be pinned either.
	if _, err := peerDigest([][]byte{der}); !errors.Is(err, ErrPeer) {
		t.Fatalf("peerDigest accepted a P-384 certificate: %v", err)
	}
}

// rawDial handshakes with the given client certificate and groups, skipping
// this package's own client so the test can offer what it should not.
func rawDial(t *testing.T, r *rig, cert tls.Certificate, groups []tls.CurveID) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tr := &quic.Transport{Conn: udp(t)}
	conf := &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: groups,
		NextProtos: []string{ALPN}, InsecureSkipVerify: true, //nolint:gosec // the test pins nothing, only the node's group and key checks are under test
	}
	c, err := tr.Dial(ctx, r.addr, conf, &quic.Config{HandshakeIdleTimeout: 2 * time.Second})
	if err != nil {
		return err
	}
	defer func() { _ = c.CloseWithError(0, "") }()
	// QUIC reports a refused client certificate after the client's side is
	// done, so prove the node let us in by sending an Offer and hearing back.
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if err := workspacelink.WriteFrame(st, workspacelink.StandardLimits, workspacelink.TypeOffer, []byte("tok")); err != nil {
		return err
	}
	_, err = workspacelink.ReadHeader(st, workspacelink.StandardLimits)
	return err
}

func TestImpostorNodeIsRefusedByTheAgent(t *testing.T) {
	r := newRig(t)
	other, _ := NewIdentity()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := Dial(ctx, udp(t), r.addr, r.aid, other.Digest) // the grant names a different node key
	if err == nil || !strings.Contains(err.Error(), ErrNodeKey.Error()) {
		t.Fatalf("err = %v, want %v", err, ErrNodeKey)
	}
}

func TestGrantForAnotherNodeIsRefused(t *testing.T) {
	r := newRig(t)
	other, _ := NewIdentity()
	r.setGrant(func(g *workspacelink.Grant) { g.NodeKeyDigest = other.Digest })
	typ, p, err := r.offer(t, r.aid, r.nid.Digest, "tok")
	wantRefusal(t, typ, p, err, workspacelink.CodeGrant, "node key")
}

func TestGrantForAnotherAgentKeyIsRefused(t *testing.T) {
	r := newRig(t)
	stolen, _ := NewIdentity() // someone who captured the token but holds another key
	typ, p, err := r.offer(t, stolen, r.nid.Digest, "tok")
	wantRefusal(t, typ, p, err, workspacelink.CodeGrant, "agent key")

	r.setGrant(func(g *workspacelink.Grant) { g.AgentKeyDigest = "" }) // and a grant that names no agent is no bearer token
	typ, p, err = r.offer(t, r.aid, r.nid.Digest, "tok")
	wantRefusal(t, typ, p, err, workspacelink.CodeGrant, "agent key")
}

func TestExpiredGrantIsRefusedOverTheLink(t *testing.T) {
	r := newRig(t)
	r.setGrant(func(g *workspacelink.Grant) { g.ExpiresAt = time.Now().Add(-time.Second) })
	typ, p, err := r.offer(t, r.aid, r.nid.Digest, "tok")
	wantRefusal(t, typ, p, err, workspacelink.CodeGrant, "expired")
}

func TestReplayAfterRestartIsRefused(t *testing.T) {
	r := newRig(t)
	if typ, p, err := r.offer(t, r.aid, r.nid.Digest, "tok"); err != nil || typ != workspacelink.TypeAck {
		t.Fatalf("first use: %s %q %v", typ, p, err)
	}
	// The first node stops, and the restarted one gets only a copy of the log
	// in a directory it has never seen. workspacelink keeps used grants in the
	// Node (no package state), so the file is the only thing that crosses over:
	// if the claim were never written down, the replay would be acked.
	r.stop()
	b, err := os.ReadFile(r.log)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	r.log = filepath.Join(t.TempDir(), "used-grants")
	if err := os.WriteFile(r.log, b, 0o600); err != nil {
		t.Fatal(err)
	}
	r.start(t)
	typ, p, err := r.offer(t, r.aid, r.nid.Digest, "tok")
	wantRefusal(t, typ, p, err, workspacelink.CodeGrant, "already used")
}

func TestNodeServesOnlyWithTheKeyItNames(t *testing.T) {
	r := newRig(t)
	rotated, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	node := func(digest string) *workspacelink.Node {
		return &workspacelink.Node{WorkspaceID: wsID, NodeKeyDigest: digest, Verifier: r, GrantLog: r.log}
	}
	// The key rotated and the configuration still names the old one, or the
	// other way round, or an Identity whose Digest field claims a key its
	// certificate does not hold: each is a node whose TLS identity and grant
	// check disagree, and it must not serve.
	liar := &Identity{Cert: rotated.Cert, Digest: r.nid.Digest}
	for name, c := range map[string]struct {
		id     *Identity
		digest string
	}{
		"rotated key, stale digest":    {rotated, r.nid.Digest},
		"stale key, rotated digest":    {r.nid, rotated.Digest},
		"digest field lies":            {liar, r.nid.Digest},
		"no digest configured":         {r.nid, ""},
		"identity with no certificate": {&Identity{Digest: r.nid.Digest}, r.nid.Digest},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := Serve(ctx, udp(t), c.id, node(c.digest))
		cancel()
		if !errors.Is(err, ErrNodeKey) {
			t.Errorf("%s: Serve returned %v, want %v", name, err, ErrNodeKey)
		}
	}
	// Control: the rotated key with its own digest serves, and an agent pinned
	// to the rotated digest completes a handshake with it.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	pc := udp(t)
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, pc, rotated, node(rotated.Digest)) }()
	l, err := Dial(ctx, udp(t), pc.LocalAddr(), r.aid, rotated.Digest)
	if err != nil {
		cancel()
		t.Fatalf("an agent pinned to the rotated key could not reach the node: %v (Serve: %v)", err, <-done)
	}
	_ = l.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

// TestHandshakesPastTheCapAreRefusedBeforeTheNodeDoesTheWork plays the
// attacker who opens handshakes and never finishes them. maxConns clients each
// stall in GetClientCertificate, which runs only after the node has done its
// ML-KEM encapsulation and ML-DSA signature and sent its flight. While all of
// them are held, four more clients must each be refused with
// CONNECTION_REFUSED, before the node does that work for them.
func TestHandshakesPastTheCapAreRefusedBeforeTheNodeDoesTheWork(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	defer wg.Wait() // after release below: deferred calls run last first
	hold := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(hold) }) }
	defer release()
	// stall dials with a client that signals reached once the node's flight is
	// in, then waits for hold. It returns the dial's error.
	stall := func(reached chan<- struct{}) error {
		conf := &tls.Config{
			MinVersion: tls.VersionTLS13, CurvePreferences: Groups, NextProtos: []string{ALPN},
			InsecureSkipVerify: true, //nolint:gosec // the attacker pins nothing
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				reached <- struct{}{}
				select {
				case <-hold:
				case <-ctx.Done():
				}
				return &r.aid.Cert, nil
			},
		}
		tr := &quic.Transport{Conn: udp(t)}
		defer func() { _ = tr.Close() }()
		c, err := tr.Dial(ctx, r.addr, conf, &quic.Config{HandshakeIdleTimeout: 15 * time.Second})
		if err != nil {
			return err
		}
		_ = c.CloseWithError(0, "")
		return nil
	}

	reached := make(chan struct{}, maxConns)
	early := make(chan error, maxConns)
	for range maxConns {
		wg.Go(func() {
			if err := stall(reached); err != nil {
				early <- err
			}
		})
	}
	for i := range maxConns {
		select {
		case <-reached:
		case err := <-early:
			t.Fatalf("holder %d was refused while slots were free: %v", i, err)
		case <-ctx.Done():
			t.Fatalf("only %d of %d holders reached the client certificate", i, maxConns)
		}
	}

	// Every slot is held by a handshake in progress. The next ones get nothing.
	const extra = 4
	extraReached := make(chan struct{}, extra)
	for i := range extra {
		err := stall(extraReached)
		var te *quic.TransportError
		if !errors.As(err, &te) || !te.Remote || te.ErrorCode != quic.ConnectionRefused {
			t.Fatalf("extra handshake %d: err %v, want the node's CONNECTION_REFUSED", i, err)
		}
	}
	if n := len(extraReached); n != 0 {
		t.Fatalf("the node did the handshake work for %d connections past the cap", n)
	}

	// The slots come back: once the held connections are gone a real peer gets in.
	release()
	wg.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for {
		typ, p, err := r.offer(t, r.aid, r.nid.Digest, "tok")
		if err == nil && typ == workspacelink.TypeAck {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the burst a real peer got %s %q %v", typ, p, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestNodeWithoutAGrantLogWillNotServe(t *testing.T) {
	n := &workspacelink.Node{}
	if err := Serve(context.Background(), udp(t), &Identity{}, n); err == nil {
		t.Fatal("served with nowhere to remember grants")
	}
}

func TestIdlePeerIsDropped(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := Dial(ctx, udp(t), r.addr, r.aid, r.nid.Digest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	// Opens the stream, then says one byte of a frame header and stops.
	if _, err := l.Stream.Write([]byte{byte(workspacelink.TypeOffer)}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = l.Stream.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, err = io.ReadAll(l.Stream) // the node answers with a frame refusal, then ends the stream
	if time.Since(start) > 3*time.Second {
		t.Fatalf("peer still held the link after %s (err %v)", time.Since(start), err)
	}
	// The lock is free: a second peer gets a real answer, not "busy".
	typ, p, err := r.offer(t, r.aid, r.nid.Digest, "tok")
	if err != nil || typ != workspacelink.TypeAck {
		t.Fatalf("second peer: %s %q %v", typ, p, err)
	}
}

func TestConnectionThatNeverOpensAStreamIsDropped(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := Dial(ctx, udp(t), r.addr, r.aid, r.nid.Digest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	select {
	case <-l.conn.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatal("silent connection still open after the idle period")
	}
}
