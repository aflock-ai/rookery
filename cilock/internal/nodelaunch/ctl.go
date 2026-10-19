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

//go:build linux

package nodelaunch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
)

// CtlHandshake is the node's side of the shim control socket. It implements
// Handshake: Run returns nil only after it has sent go, and it sends go only
// for a launch whose receipt the platform already holds.
type CtlHandshake struct {
	SocketPath func(user string) string
	// OnHello runs while the shim is blocked between hello and go: the kernel
	// read-back and the receipt (lanes C5, C6). An error refuses the launch, and
	// so does a nil error that left no uploaded receipt on the launch.
	OnHello func(ctx context.Context, l Launch, h nodectl.Hello, sessionKey *ecdsa.PublicKey) error
	Timeout time.Duration
}

// Run listens once on the agent's control socket, accepts exactly one
// connection, and talks only to the unit's main process running as the agent.
func (c CtlHandshake) Run(ctx context.Context, l Launch) error {
	path := c.SocketPath(l.User)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("control socket: %w", err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	ln.SetUnlinkOnClose(true)
	defer func() { _ = ln.Close() }()
	// The directory (0750, the agent's group) decides who can reach the socket.
	if err := os.Chmod(path, 0o666); err != nil { // #nosec G302 -- guarded by the 0750 directory
		return fmt.Errorf("control socket: %w", err)
	}
	deadline := time.Now().Add(c.Timeout)
	_ = ln.SetDeadline(deadline)
	conn, err := ln.AcceptUnix()
	if err != nil {
		return fmt.Errorf("the shim did not connect: %w", err)
	}
	_ = ln.Close() // one connection per launch
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(deadline)
	peer, err := peerCred(conn)
	if err != nil {
		return err
	}
	if peer.PID != int(l.MainPID) || peer.UID != l.UID {
		return fmt.Errorf("control peer is pid %d uid %d, not the unit's main pid %d as uid %d", peer.PID, peer.UID, l.MainPID, l.UID)
	}
	return c.converse(ctx, conn, l)
}

func (c CtlHandshake) converse(ctx context.Context, conn net.Conn, l Launch) error {
	r := nodectl.NewReader(conn)
	if err := nodectl.Write(conn, nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: l.ID, Argv: l.Argv}); err != nil {
		return err
	}
	var hello nodectl.Hello
	if err := nodectl.Read(r, &hello); err != nil {
		return err
	}
	refuse := func(code string, err error) error {
		_ = nodectl.Write(conn, nodectl.Verdict{Type: nodectl.TypeRefuse, Code: code})
		return err
	}
	if err := hello.Validate(); err != nil {
		return refuse("hello", err)
	}
	key, err := sessionKey(hello.SessionPubDERB64)
	if err != nil {
		return refuse("session-key", err)
	}
	if c.OnHello == nil {
		return refuse(CodeReceipt, fmt.Errorf("%w: the node issues no receipt", ErrReceipt))
	}
	if err := c.OnHello(ctx, l, hello, key); err != nil {
		return refuse("boundary", err)
	}
	// Go lets the shim exec the agent, and nothing after it can take that back,
	// so the receipt is checked here, before go, not by the caller afterwards.
	if l.receipt == nil || l.receipt.gitoid == "" {
		return refuse(CodeReceipt, fmt.Errorf("%w: the read-back returned without an uploaded receipt", ErrReceipt))
	}
	// The receipt is uploaded. If go cannot be sent the shim never got it, so the
	// agent never exec'd and nothing is signed with the session key: no
	// attestation can bind to that receipt (B7). Handle kills the unit.
	return nodectl.Write(conn, nodectl.Verdict{Type: nodectl.TypeGo})
}

// sessionKey accepts only an SPKI-encoded ECDSA P-256 public key (B7).
func sessionKey(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("session key: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("session key: %w", err)
	}
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("session key: want ECDSA P-256")
	}
	return key, nil
}
