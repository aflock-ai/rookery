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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
)

// SignerDoor opens each launch's sign.sock (alps2-node-signer.md sections 2
// and 3). The listener exists from before go until the launch's invocation
// ends; a connection is served only when the kernel says the peer is this
// launch.
type SignerDoor struct {
	SocketPath        func(user string) string
	Backend           nodesigner.Backend
	MaxStatementBytes int
	// Proc reads the peer's /proc; the zero value reads the host's.
	Proc Proc
}

// Proc reads the two /proc facts the peer check compares.
type Proc struct {
	StartTime func(pid int) (string, error) // /proc/<pid>/stat field 22
	Cgroup    func(pid int) (string, error) // the path of the one 0:: line
}

// signerReadyWait bounds how long a connection that arrives before the
// receipt is recorded waits for it. go is sent only after the receipt is
// uploaded, so a real agent waits for nothing more than Handle's return.
var signerReadyWait = 10 * time.Second

// door is one launch's open listener.
type door struct {
	ln       *net.UnixListener
	ready    chan struct{} // closed once srv is set, or when the door closes
	srv      *nodesigner.Server
	closeOne sync.Once
	cancel   context.CancelFunc // ends the accept loop and any connection still being served

	// mu guards closed; active counts connections being served, so close
	// can wait for a signature in flight before the launch's list is read.
	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
}

// enter admits one connection unless the door has closed.
func (dr *door) enter() bool {
	dr.mu.Lock()
	defer dr.mu.Unlock()
	if dr.closed {
		return false
	}
	dr.active.Add(1)
	return true
}

// signed is every gitoid this launch's door signed and uploaded, read after
// close, so nothing is still being signed: [] when it signed nothing.
func (dr *door) signed() []string {
	if dr == nil || dr.srv == nil {
		return []string{}
	}
	return dr.srv.Signed()
}

// open listens at the launch's path before the handshake, so the socket is
// there when go lets the agent run.
func (d *SignerDoor) open(ctx context.Context, units unitManager, l Launch) (*door, error) {
	path := d.SocketPath(l.User)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("sign socket: %w", err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("sign socket: %w", err)
	}
	ln.SetUnlinkOnClose(true)
	// The directory (0750, the agent's group) decides who reaches it; the peer check decides authority.
	if err := os.Chmod(path, 0o666); err != nil { // #nosec G302 -- guarded by the 0750 directory
		_ = ln.Close()
		return nil, fmt.Errorf("sign socket: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	dr := &door{ln: ln, ready: make(chan struct{}), cancel: cancel}
	go func() {
		_ = acceptLoop(ctx, ln, maxLaunchConns, func(c net.Conn) {
			uc, ok := c.(*net.UnixConn)
			if !ok || !dr.enter() {
				_ = c.Close()
				return
			}
			defer dr.active.Done()
			d.serveConn(ctx, units, l, dr, uc)
		})
	}()
	return dr, nil
}

// serve makes the door answer for the launch whose receipt is now recorded.
// srv is written only before ready closes, so a reader past ready sees it.
func (dr *door) serve(srv *nodesigner.Server) {
	dr.closeOne.Do(func() { dr.srv = srv; close(dr.ready) })
}

// close removes the socket, refuses a connection still waiting for the
// receipt, and returns once no connection is being served.
func (dr *door) close() {
	if dr == nil {
		return
	}
	dr.mu.Lock()
	dr.closed = true
	dr.mu.Unlock()
	dr.closeOne.Do(func() { close(dr.ready) })
	dr.cancel()
	_ = dr.ln.Close()
	dr.active.Wait()
}

func (d *SignerDoor) serveConn(ctx context.Context, units unitManager, l Launch, dr *door, c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	// A launch that ends stops waiting for a request line, so close is not held by an idle peer.
	stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
	defer stop()
	if code, err := d.checkPeer(ctx, units, l, c); err != nil {
		refuseSign(c, code, err.Error())
		return
	}
	select {
	case <-dr.ready:
	case <-time.After(signerReadyWait):
		refuseSign(c, nodeevidence.RefuseSignerLaunchEnded, "the launch has no recorded receipt")
		return
	}
	if dr.srv == nil {
		refuseSign(c, nodeevidence.RefuseSignerLaunchEnded, "the launch has no recorded receipt")
		return
	}
	_ = dr.srv.Serve(ctx, c)
}

// checkPeer is section 3: the kernel's uid, the cgroup bracketed by the
// process start time (a pid recycled between the reads changes it), then
// the unit still on the invocation the receipt was issued for. Nothing the
// peer sent is read first.
func (d *SignerDoor) checkPeer(ctx context.Context, units unitManager, l Launch, c *net.UnixConn) (string, error) {
	peer, err := peerCred(c)
	if err != nil {
		return nodeevidence.RefuseSignerPeer, errors.New("the peer's credentials could not be read")
	}
	if peer.UID != l.UID {
		return nodeevidence.RefuseSignerPeer, fmt.Errorf("peer uid %d is not the launch's uid %d", peer.UID, l.UID)
	}
	proc := d.Proc.orHost()
	before, err1 := proc.StartTime(peer.PID)
	cg, err2 := proc.Cgroup(peer.PID)
	after, err3 := proc.StartTime(peer.PID)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nodeevidence.RefuseSignerPeer, fmt.Errorf("peer pid %d: %w", peer.PID, err)
	}
	if before != after {
		return nodeevidence.RefuseSignerPeer, fmt.Errorf("peer pid %d was replaced while it was read", peer.PID)
	}
	if cg != l.ControlGroup {
		return nodeevidence.RefuseSignerPeer, fmt.Errorf("peer pid %d is in cgroup %q, not the launch's %q", peer.PID, cg, l.ControlGroup)
	}
	st, err := units.State(ctx, l.User)
	if err != nil || st.ActiveState != "active" || st.InvocationID != l.InvocationID {
		return nodeevidence.RefuseSignerLaunchEnded, errors.New("the launch's invocation is no longer running")
	}
	return "", nil
}

func refuseSign(c net.Conn, code, msg string) {
	b, err := json.Marshal(nodeevidence.SignResult{Type: nodeevidence.MsgSignResult, Refusal: &nodeevidence.Refusal{Code: code, Message: msg}})
	if err == nil {
		_, _ = c.Write(append(b, '\n'))
	}
}

func (p Proc) orHost() Proc {
	if p.StartTime == nil {
		p.StartTime = procStartTime
	}
	if p.Cgroup == nil {
		p.Cgroup = procCgroup
	}
	return p
}

// procStartTime is field 22 of /proc/<pid>/stat, counted after the last ')'
// so a command name holding spaces or parentheses cannot shift it.
func procStartTime(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return "", errors.New("stat has no command name")
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 20 { // field 3 is fields[0], so 22 is fields[19]
		return "", errors.New("stat is too short")
	}
	return fields[19], nil
}

// procCgroup is the path of a unified-hierarchy process: exactly one line, 0::<path>.
func procCgroup(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "0::") {
		return "", errors.New("not a single cgroup v2 line")
	}
	return strings.TrimPrefix(lines[0], "0::"), nil
}
