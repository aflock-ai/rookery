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

//go:build darwin

package nodelaunch

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"

	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/sbcheck"
	"golang.org/x/sys/unix"
)

// checkCtlPeer admits the box's agent pid (macos-es-observer.md section
// 13.3): the job's process is the unsandboxed observer, which spawns the
// shim, and the shim execs the agent in place. So the peer the kernel names
// (LOCAL_PEERPID) must not be the job's pid, must be its child, must run as
// the agent with every uid, and the job must still be on the run and pid
// observe recorded once both are read. Only then is it the launch's AgentPID.
// The ES statement at session end (5e) proves the same descent from the
// observer's side; until then this check is all that stands behind it.
func (c CtlHandshake) checkCtlPeer(ctx context.Context, peer PeerCred, l *Launch) error {
	if peer.PID < 1 || peer.PID == int(l.MainPID) || peer.UID != l.UID {
		return fmt.Errorf("control peer is pid %d uid %d, not a child of the box job %d as uid %d", peer.PID, peer.UID, l.MainPID, l.UID)
	}
	p, err := procOf(peer.PID)
	if err != nil {
		return fmt.Errorf("control peer pid %d: %w", peer.PID, err)
	}
	if p.ppid != int(l.MainPID) || !p.runsAs(l.UID) {
		return fmt.Errorf("control peer pid %d has parent %d and uids %d/%d/%d, not the box job %d's child as uid %d",
			peer.PID, p.ppid, p.ruid, p.euid, p.svuid, l.MainPID, l.UID)
	}
	if c.Units == nil {
		return errors.New("no unit manager to re-read the box job with")
	}
	st, err := c.Units.State(ctx, l.User)
	if err != nil {
		return fmt.Errorf("re-reading the box job: %w", err)
	}
	if st.ActiveState != stateActive || st.MainPID != l.MainPID || st.InvocationID != l.InvocationID {
		return fmt.Errorf("box job is now %s pid %d (%s), not the started pid %d (%s)", st.ActiveState, st.MainPID, st.InvocationID, l.MainPID, l.InvocationID)
	}
	l.AgentPID = peer.PID
	return nil
}

// checkHello holds the hello to the image it came from (macos-es-observer.md
// section 13.3): the agent pid must be running the shim, by the cdhash the
// kernel reports for it, so the measure in the hello is this shim's. And
// the hello must name the agent by cdhash: an agent with no code signature
// has nothing the node could hold its pid to after go, so it is refused.
func (c CtlHandshake) checkHello(l Launch, h nodectl.Hello) error {
	if h.AgentCDHash == "" {
		return errors.New("hello names no agent cdhash: an unsigned agent is refused")
	}
	shim := c.ShimPath
	if shim == "" {
		shim = nodeunit.DarwinShimPath
	}
	want, err := imageCDHash(shim)
	if err != nil {
		return fmt.Errorf("the shim image %s: %w", shim, err)
	}
	if got, err := sbcheck.ProcessCDHash(l.AgentPID); err != nil || got != want {
		return fmt.Errorf("control peer pid %d runs cdhash %q, not the shim's %s (%v)", l.AgentPID, got, want, err)
	}
	return nil
}

// afterGo holds the agent pid to job.agent_cdhash at the first point the
// node can see its exec. The shim keeps this connection open, close-on-exec,
// into its execve, so the kernel closes it, and the node reads EOF, only
// once the agent image is in place: measured 2026-10-25 on macOS 14.8.9,
// csops at EOF named the new image and never the old one
// (macos-es-observer.md section 13.3). A byte instead of EOF, a timeout, or another cdhash is a violation.
// An agent that execs again before csops runs is not caught here; only the
// session's ES exec events (5e) see that.
func (CtlHandshake) afterGo(r io.Reader, l Launch, h nodectl.Hello) error {
	v := &ImageViolation{LaunchID: l.ID, PID: l.AgentPID, Want: h.AgentCDHash}
	var b [1]byte
	if n, err := r.Read(b[:]); n > 0 || !errors.Is(err, io.EOF) {
		v.Reason = fmt.Sprintf("the shim did not exec after go (read %d bytes, %v)", n, err)
		return v
	}
	got, err := sbcheck.ProcessCDHash(l.AgentPID)
	switch {
	case err != nil:
		v.Reason = "csops: " + err.Error()
	case got != v.Want:
		v.Got, v.Reason = got, "the pid runs another image"
	default:
		return nil
	}
	return v
}

// held is M2's rule that a sandbox reading binds to a pid held across it
// (readSandbox runs in OnHello, before this). The shim is blocked on go, so
// its end of the connection is open and silent; a shim that died, whose pid
// could then name another process, has closed it. Anything but EAGAIN on a
// non-blocking peek, or bytes already buffered, refuses before go.
func (CtlHandshake) held(r *bufio.Reader, conn net.Conn) error {
	if r.Buffered() > 0 {
		return errors.New("the shim wrote before go")
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return errors.New("the control connection has no descriptor to peek")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var n int
	var perr error
	if err := raw.Control(func(fd uintptr) {
		var b [1]byte
		n, _, perr = unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT) // #nosec G115 -- a socket fd fits an int
	}); err != nil {
		return err
	}
	if errors.Is(perr, unix.EAGAIN) {
		return nil
	}
	return fmt.Errorf("the shim is gone or wrote before go (peeked %d bytes, %v)", n, perr)
}

// imageCDHash is the cdhash an arm64 kernel computes for the file at p.
func imageCDHash(p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- the node's own root-owned shim path
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	return sbcheck.ImageCDHash(f, st.Size())
}

// proc is what the kernel reports of a process: its parent, its real,
// effective and saved uids, and its groups.
type proc struct {
	ppid, ruid, euid, svuid int
	groups                  []int
}

func (p proc) runsAs(uid int) bool { return p.ruid == uid && p.euid == uid && p.svuid == uid }

// procOf reads pid by sysctl kern.proc.pid. A reading that names another
// pid, which is what a pid with no process returns, is refused.
func procOf(pid int) (proc, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return proc{}, err
	}
	if int(kp.Proc.P_pid) != pid {
		return proc{}, fmt.Errorf("kern.proc.pid names pid %d, not %d", kp.Proc.P_pid, pid)
	}
	e := kp.Eproc
	n := min(max(int(e.Ucred.Ngroups), 0), len(e.Ucred.Groups))
	groups := make([]int, 0, n)
	for _, g := range e.Ucred.Groups[:n] {
		groups = append(groups, int(g))
	}
	return proc{ppid: int(e.Ppid), ruid: int(e.Pcred.P_ruid), euid: int(e.Ucred.Uid), svuid: int(e.Pcred.P_svuid), groups: groups}, nil
}
