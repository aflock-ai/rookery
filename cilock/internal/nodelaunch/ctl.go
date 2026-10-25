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

//go:build linux || darwin

package nodelaunch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
)

// ErrAgentImage wraps every ImageViolation.
var ErrAgentImage = errors.New("agent image")

// ImageViolation is a Mac agent pid that, at the first point after go the
// node can see its exec, was not running the image its receipt names
// (job.agent_cdhash). The receipt is already uploaded, so the node kills the
// box and keeps this for the session-end statement (5e) to carry.
type ImageViolation struct {
	LaunchID string
	PID      int
	Want     string // job.agent_cdhash
	Got      string // csops(CS_OPS_CDHASH) on PID; "" when it could not be read
	Reason   string
}

func (v *ImageViolation) Error() string {
	return fmt.Sprintf("agent pid %d of launch %s: %s (want cdhash %s, got %q)", v.PID, v.LaunchID, v.Reason, v.Want, v.Got)
}

func (v *ImageViolation) Unwrap() error { return ErrAgentImage }

// CtlHandshake is the node's side of the shim control socket. It implements
// Handshake: Run returns nil only after it has sent go, and it sends go only
// for a launch whose receipt the platform already holds.
type CtlHandshake struct {
	SocketPath func(user string) string
	// OnHello runs while the shim is blocked between hello and go: the kernel
	// read-back and the receipt (lanes C5, C6). An error refuses the launch, and
	// so does a nil error that left no uploaded receipt on the launch.
	OnHello func(ctx context.Context, l Launch, h nodectl.Hello) error
	Timeout time.Duration
	// Units re-reads a Mac box's job after the peer checks; Linux reads
	// nothing more than the peer.
	Units unitManager
	// ShimPath is the image a Mac box's control peer must be running at
	// hello; "" is nodeunit.DarwinShimPath. Linux reads nothing of it.
	ShimPath string
}

// Run listens once on the agent's control socket, accepts exactly one
// connection, and talks only to the process checkCtlPeer places in the box:
// the unit's main process on Linux, the job's child on a Mac.
func (c CtlHandshake) Run(ctx context.Context, l Launch) error {
	path := c.SocketPath(l.User)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("control socket: %w", err)
	}
	ln, err := net.ListenUnix(unixNet, &net.UnixAddr{Name: path, Net: unixNet})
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
	if err := c.checkCtlPeer(ctx, peer, &l); err != nil {
		return err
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
	if err := c.checkHello(l, hello); err != nil {
		return refuse("hello", err)
	}
	if c.OnHello == nil {
		return refuse(CodeReceipt, fmt.Errorf("%w: the node issues no receipt", ErrReceipt))
	}
	if err := c.OnHello(ctx, l, hello); err != nil {
		return refuse("boundary", err)
	}
	// Go lets the shim exec the agent, and nothing after it can take that back,
	// so the receipt is checked here, before go, not by the caller afterwards.
	if l.receipt == nil || l.receipt.gitoid == "" {
		return refuse(CodeReceipt, fmt.Errorf("%w: the read-back returned without an uploaded receipt", ErrReceipt))
	}
	if err := c.held(r, conn); err != nil {
		return refuse("boundary", err)
	}
	// The receipt is uploaded. If go cannot be sent the shim never got it, so the
	// agent never exec'd and nothing is signed under the session key: no
	// attestation can bind to that receipt (B7). Handle kills the unit.
	if err := nodectl.Write(conn, nodectl.Verdict{Type: nodectl.TypeGo}); err != nil {
		return err
	}
	return c.afterGo(r, l, hello)
}
