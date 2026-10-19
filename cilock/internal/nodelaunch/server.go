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
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"golang.org/x/sys/unix"
)

// PeerCred is the kernel's SO_PEERCRED answer for a connection: who asked.
type PeerCred struct{ PID, UID, GID int }

// Launch is one started session: requester, agent, hashed boundary, and the unit's main pid.
type Launch struct {
	ID           string
	Requester    PeerCred
	User         string
	UID          int
	Argv         []string
	Profile      nodeevidence.Profile
	MainPID      uint32
	ControlGroup string
}

// Handshake is the one-shot exchange with the unit's shim (C4); nil means it may exec the agent.
type Handshake interface {
	Run(ctx context.Context, l Launch) error
}

type unitManager interface {
	State(ctx context.Context, user string) (UnitState, error)
	Start(ctx context.Context, user string) error
	Kill(ctx context.Context, user string) error
}

// killTimeout bounds the Kill after a failure, on a fresh ctx, not the request's.
const killTimeout = 30 * time.Second

// Server answers launch requests. Who may connect is the socket's mode and group; the
// requester's credentials are recorded, never trusted for anything else.
type Server struct {
	Units     unitManager
	Handshake Handshake
	ReadFile  func(path string) ([]byte, error)
	LookupUID func(user string) (int, error)
	NewID     func() string
	busy      sync.Map // agent user -> struct{}
}

const minAgentUID = 1000

// Handle runs one launch or refuses it. Every failure once StartUnit may have
// queued a job kills the unit; only ErrNotQueued leaves it. A unit an exited
// node left running is refused before any handshake, so it gets no receipt.
func (s *Server) Handle(ctx context.Context, peer PeerCred, req Request) Result {
	if _, loaded := s.busy.LoadOrStore(req.User, struct{}{}); loaded {
		return Result{Refusal: "a launch for " + req.User + " is already in progress"}
	}
	defer s.busy.Delete(req.User)
	l, err := s.prepare(ctx, peer, req)
	if err != nil {
		return Result{Refusal: err.Error()}
	}
	err = s.Units.Start(ctx, req.User)
	if errors.Is(err, ErrNotQueued) {
		return Result{Refusal: err.Error()}
	}
	if err == nil {
		err = s.observe(ctx, &l)
	}
	if err != nil {
		kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), killTimeout)
		defer cancel()
		if kerr := s.Units.Kill(kctx, req.User); kerr != nil {
			err = fmt.Errorf("%w; and killing the unit failed: %v", err, kerr)
		}
		return Result{Refusal: err.Error()}
	}
	return Result{LaunchID: l.ID, MainPID: l.MainPID}
}

// prepare checks the unit is idle and runs the published template plus this user's drop-in
// for this workspace, and hashes those same bytes into the profile.
func (s *Server) prepare(ctx context.Context, peer PeerCred, req Request) (Launch, error) {
	st, err := s.Units.State(ctx, req.User)
	if err != nil {
		return Launch{}, err
	}
	// The files on disk are not what systemd would run until a daemon-reload, so hashing them
	// would describe a boundary the agent does not get. Refuse before reading any of them.
	if st.NeedReload {
		return Launch{}, fmt.Errorf("unit for %s has changed on disk since systemd loaded it; run systemctl daemon-reload", req.User)
	}
	if st.ActiveState != "inactive" && st.ActiveState != "failed" {
		return Launch{}, fmt.Errorf("unit for %s is %s, not inactive", req.User, st.ActiveState)
	}
	template, err := s.ReadFile(st.Fragment)
	if err != nil {
		return Launch{}, fmt.Errorf("reading %s: %w", st.Fragment, err)
	}
	files := make([]nodeunit.DropInFile, 0, len(st.DropIns))
	for _, p := range st.DropIns {
		b, err := s.ReadFile(p)
		if err != nil {
			return Launch{}, fmt.Errorf("reading %s: %w", p, err)
		}
		files = append(files, nodeunit.DropInFile{Path: p, Content: b})
	}
	spec, err := nodeunit.CheckUnitFiles(req.User, st.Fragment, template, files)
	if err != nil {
		return Launch{}, err
	}
	if req.Workspace != "" && spec.Workspace != req.Workspace { // empty means the drop-in's
		return Launch{}, fmt.Errorf("workspace %s is not the one enabled for %s", req.Workspace, req.User)
	}
	profile, err := nodeunit.NewProfile(req.User, template, files)
	if err != nil {
		return Launch{}, err
	}
	uid, err := s.LookupUID(req.User)
	if err != nil || uid < minAgentUID {
		return Launch{}, fmt.Errorf("agent account %s: want a uid >= %d", req.User, minAgentUID)
	}
	return Launch{ID: s.NewID(), Requester: peer, User: req.User, UID: uid, Argv: req.Argv, Profile: profile}, nil
}

func (s *Server) observe(ctx context.Context, l *Launch) error {
	st, err := s.Units.State(ctx, l.User)
	if err != nil {
		return err
	}
	if st.MainPID == 0 || st.ControlGroup == "" {
		return errors.New("started unit reports no main pid or cgroup")
	}
	l.MainPID, l.ControlGroup = st.MainPID, st.ControlGroup
	return s.Handshake.Run(ctx, *l)
}

// Serve accepts connections until ctx ends: one request line in, one result line out.
func (s *Server) Serve(ctx context.Context, ln *net.UnixListener) error {
	go func() { <-ctx.Done(); _ = ln.Close() }()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go s.serveConn(ctx, c)
	}
}

func (s *Server) serveConn(ctx context.Context, c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	peer, err := peerCred(c)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	req, err := ReadRequest(c)
	res := Result{Refusal: fmt.Sprint(err)}
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		res = s.Handle(ctx, peer, req)
		cancel()
	}
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = writeResult(c, res)
}

func peerCred(c *net.UnixConn) (PeerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) // #nosec G115 -- a socket fd fits an int
	}); err != nil {
		return PeerCred{}, err
	}
	if serr != nil {
		return PeerCred{}, serr
	}
	return PeerCred{PID: int(cred.Pid), UID: int(cred.Uid), GID: int(cred.Gid)}, nil
}
