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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodereceipt"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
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
	Profile      nodeevidence.Profile         // Linux: the unit's systemd profile
	Box          nodeevidence.ProfileSeatbelt // darwin: the box's launchd and Seatbelt profile
	StartedAt    time.Time                    // taken before StartUnit
	MainPID      uint32
	ControlGroup string
	InvocationID string // the unit's invocation when MainPID was read
	// AgentPID is a Mac box's control peer, the shim that execs the agent,
	// set by the ctl handshake (checkCtlPeer); Linux's agent is MainPID.
	AgentPID int
	// receipt is filled by Receipts.OnHello once the receipt is uploaded. It
	// is a pointer so the copy the handshake gets writes where Handle reads.
	receipt *issued
	// door is the launch's sign.sock, open from before go; nil without a Signer.
	door *door
	// observer is a Mac box's report.sock, open from before the start; nil
	// without an ObserverDoor.
	observer *observation
}

// Handshake is the one-shot exchange with the unit's shim (C4); nil means it may exec the agent.
type Handshake interface {
	Run(ctx context.Context, l Launch) error
}

// stateInactive is the ActiveState of a unit, or a box job, that is not running.
const stateInactive = "inactive"

// stateActive is the ActiveState of a unit, or a box job, that is running.
const stateActive = "active"

// ErrNotQueued: the manager answered the start with an error; no job exists.
var ErrNotQueued = errors.New("start job not queued")

// UnitState is what the manager reports about an instance.
type UnitState struct {
	Fragment     string
	DropIns      []string
	ActiveState  string
	NeedReload   bool // NeedDaemonReload: the files on disk are not the ones systemd loaded
	MainPID      uint32
	ControlGroup string
	// InvocationID is the unit's current invocation, 32 lowercase hex digits
	// (D-Bus type ay, measured on systemd 255.4); all zeros when it has none.
	InvocationID string
	// ExecMainCode and ExecMainStatus are how the main process last ended:
	// a CLD_* code (1 exited, 2 killed, 3 dumped) and its status or signal.
	ExecMainCode, ExecMainStatus int32
}

func unitName(user string) (string, error) { return nodeunit.UnitName(user) }

type unitManager interface {
	State(ctx context.Context, user string) (UnitState, error)
	Start(ctx context.Context, user string) error
	Kill(ctx context.Context, user string) error
	Watch(ctx context.Context, user string) (<-chan struct{}, func(), error)
	Running(ctx context.Context) ([]string, error)
}

// unitHolder keeps an instance loaded after it ends, so how it ended can
// still be read (Systemd.Hold, #15243). launchd keeps a job's last exit
// status itself, so Launchd has no Hold.
type unitHolder interface {
	Hold(ctx context.Context, user string) (func(), error)
}

// Sweep stops every agent unit running when the node starts (Q3 in
// alps2-node-signer.md section 13). Its session key was in the memory of a
// node that has exited, so it can never sign again, and an agent that runs
// unable to sign looks healthy while producing nothing. Call it before
// Serve: the registry is empty, so every running unit is an orphan.
func (s *Server) Sweep(ctx context.Context) error {
	users, err := s.Units.Running(ctx)
	if err != nil {
		return fmt.Errorf("listing orphaned agent units: %w", err)
	}
	var errs []error
	for _, u := range users {
		if err := s.Units.Kill(ctx, u); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// killTimeout bounds the Kill after a failure, on a fresh ctx, not the request's.
const killTimeout = 30 * time.Second

// closeTimeout bounds signing and uploading the statement that closes a launch.
const closeTimeout = time.Minute

// Server answers launch requests. Who may connect is the socket's mode and group; the
// requester's credentials are recorded, never trusted for anything else.
type Server struct {
	Units     unitManager
	Handshake Handshake
	ReadFile  func(path string) ([]byte, error)
	LookupUID func(user string) (int, error)
	NewID     func() string
	// Status is what node.status reports besides the launches: this
	// process, the URLs it resolved and the key it signs with.
	Status nodeevidence.NodeStatus
	// ProcView, when set, is read on each node.status into its proc_view:
	// what this account sees of /proc (nodereadback.ProcView).
	ProcView func() string
	// Signer opens each launch's sign.sock; nil launches without one.
	Signer *SignerDoor
	// Identity, when set, must succeed before a unit is started: the node
	// holds a node SPIFFE leaf it can sign this launch's receipt with. A
	// failure refuses the launch as CodeNodeIdentity. Nil requires none.
	Identity func(ctx context.Context) error
	// Observer serves a Mac box's report.sock and closes each launch with
	// its launch-privilege statement; nil (Linux) serves none.
	Observer *ObserverDoor
	// MaxLaunchConns caps node.sock connections whose request is being
	// judged; 0 means DefaultMaxLaunchConns. One over it is answered
	// node-busy, never reset.
	MaxLaunchConns int
	busy           sync.Map // agent user -> struct{}

	mu   sync.Mutex
	live map[string]*live // the launch registry: agent user -> its launch until the unit's invocation ends
}

// live is one registry entry. end is set, then done closed, when the
// tracker sees the invocation end; end stays nil when how it ended is not
// known (another invocation replaced it, or the bus went away).
type live struct {
	Launch
	done chan struct{}
	end  *nodeevidence.LaunchEnded
	// release drops the hold on the unit once its end has been read; nil
	// when the unit could not be held.
	release func()
	// privilege is the gitoid of the statement that closed a Mac launch, or
	// why none was uploaded; set before done closes.
	privilege    string
	privilegeErr error
}

// trackRecheck re-reads the unit when no property change arrives, so a
// failed read is retried rather than waited on forever.
var trackRecheck = 10 * time.Second

const minAgentUID = 1000

// Handle runs one launch or refuses it. Every failure once StartUnit may have
// queued a job kills the unit; only ErrNotQueued leaves it. A unit an exited
// node left running is refused before any handshake, so it gets no receipt.
// The only success is a receipt the platform already holds: the handshake
// refuses to send go without one, and Handle checks again before it answers.
func (s *Server) Handle(ctx context.Context, peer PeerCred, req Request) Result {
	res, _ := s.handle(ctx, peer, req)
	return res
}

// Launch is Handle for a launch the node itself asks for (a compute
// workspace's step, pushgate-compute/c6h.md): requester is this process.
// ended, on a launch that started, waits for the unit's invocation to end and
// returns how it ended (nil when that was not seen) and the collections the
// launch's sign.sock signed; stop stops the unit (its KillMode and
// TimeoutStopSec are the group kill and the grace). Both are nil on a refusal.
func (s *Server) Launch(ctx context.Context, req Request) (res Result, ended func(context.Context) (*nodeevidence.LaunchEnded, error), stop func(context.Context) error) {
	res, e := s.handle(ctx, PeerCred{PID: os.Getpid(), UID: os.Getuid(), GID: os.Getgid()}, req)
	if e == nil {
		return res, nil, nil
	}
	ended = func(ctx context.Context) (*nodeevidence.LaunchEnded, error) {
		select {
		case <-e.done:
			return e.end, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	// stop acts only while this launch still holds the agent's unit: the
	// registry entry is dropped before a new launch for the agent can start,
	// and that start needs s.mu, held here across the stop.
	stop = func(ctx context.Context) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.live[req.User] != e {
			return nil // ended; the unit may already be another launch's
		}
		if st, ok := s.Units.(unitStopper); ok {
			return st.Stop(ctx, req.User)
		}
		return s.Units.Kill(ctx, req.User)
	}
	return res, ended, stop
}

// unitStopper stops a unit with its own grace (Systemd.Stop); a manager
// without it is killed outright.
type unitStopper interface {
	Stop(ctx context.Context, user string) error
}

// handle is Handle plus the registry entry of a launch that succeeded, which
// its tracker ends.
func (s *Server) handle(ctx context.Context, peer PeerCred, req Request) (Result, *live) {
	if _, loaded := s.busy.LoadOrStore(req.User, struct{}{}); loaded {
		return refusal(CodeBusy, fmt.Errorf("a launch for %s is already in progress", req.User)), nil
	}
	defer s.busy.Delete(req.User)
	// One invocation per user is tracked at a time, so no end can be
	// attributed to a launch it does not belong to.
	if s.registered(req.User) != nil {
		return refusal(CodeBusy, fmt.Errorf("the previous launch for %s has not been seen to end", req.User)), nil
	}
	l, err := s.prepare(ctx, peer, req)
	if err != nil {
		return refusal(CodeUnit, err), nil
	}
	// The observer connects back as soon as the box starts, so report.sock
	// listens first; a box whose observer has nowhere to report runs nothing.
	if s.Observer != nil {
		o, lerr := s.Observer.listen(req.User)
		if lerr != nil {
			return refusal(CodeUnit, lerr), nil
		}
		l.observer = o
	}
	// Before the hold and the start: a node with no leaf starts nothing.
	if s.Identity != nil {
		if ierr := s.Identity(ctx); ierr != nil {
			l.observer.abandon()
			return refusal(CodeNodeIdentity, fmt.Errorf("the node holds no node SPIFFE leaf: %w", ierr)), nil
		}
	}
	release := s.hold(ctx, req.User)
	l.StartedAt, l.receipt = time.Now(), new(issued)
	code, err := CodeStart, s.Units.Start(ctx, req.User)
	if errors.Is(err, ErrNotQueued) {
		l.observer.abandon()
		release()
		return refusal(code, err), nil
	}
	if err == nil {
		code, err = s.observe(ctx, &l)
	}
	if err == nil && l.receipt.gitoid == "" {
		code, err = CodeReceipt, errors.New("the handshake succeeded without an uploaded receipt")
	}
	if err != nil {
		l.door.close()
		l.observer.abandon()
		kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), killTimeout)
		defer cancel()
		if kerr := s.Units.Kill(kctx, req.User); kerr != nil {
			err = fmt.Errorf("%w; and killing the unit failed: %v", err, kerr)
		}
		release()
		return refusal(code, err), nil
	}
	if l.door != nil {
		// A collection's launch-receipt subject carries the bare hex, so the door does too.
		l.door.serve(&nodesigner.Server{Launch: nodesigner.Launch{ID: l.ID, ReceiptGitoid: nodereceipt.GitoidHex(l.receipt.gitoid),
			Principal: l.receipt.principal, SessionKey: l.receipt.sessionKey},
			Backend: s.Signer.Backend, MaxStatementBytes: s.Signer.MaxStatementBytes})
	}
	e := s.register(ctx, l, release)
	return Result{Type: nodeevidence.MsgLaunchResult, LaunchID: l.ID, ReceiptGitoid: l.receipt.gitoid,
		ReceiptDSSEB64:    base64.StdEncoding.EncodeToString(l.receipt.envelope),
		NodeKeySPKIDERB64: base64.StdEncoding.EncodeToString(l.receipt.nodeKey)}, e
}

// hold holds the unit before the start, so an agent that exits 0 at once still
// leaves its exit to read. A unit that cannot be held still launches; its end
// may then be unknown. The release it returns is never nil.
func (s *Server) hold(ctx context.Context, user string) func() {
	if h, ok := s.Units.(unitHolder); ok {
		if r, err := h.Hold(ctx, user); err == nil {
			return r
		}
	}
	return func() {}
}

// prepare checks the agent's unit or box is idle and runs the published
// boundary (box, per OS), and resolves the agent's uid.
func (s *Server) prepare(ctx context.Context, peer PeerCred, req Request) (Launch, error) {
	st, err := s.Units.State(ctx, req.User)
	if err != nil {
		return Launch{}, err
	}
	l := Launch{Requester: peer, User: req.User, Argv: req.Argv}
	if err = s.box(st, req, &l); err != nil {
		return Launch{}, err
	}
	uid, err := s.LookupUID(req.User)
	if err != nil || uid < minAgentUID {
		return Launch{}, fmt.Errorf("agent account %s: want a uid >= %d", req.User, minAgentUID)
	}
	l.ID, l.UID = s.NewID(), uid
	return l, nil
}

// observe records the started unit's main pid and cgroup and runs the
// handshake, returning the refusal code for whatever failed.
func (s *Server) observe(ctx context.Context, l *Launch) (string, error) {
	st, err := s.Units.State(ctx, l.User)
	if err != nil {
		return CodeStart, err
	}
	if err := started(st); err != nil {
		return CodeStart, err
	}
	l.MainPID, l.ControlGroup, l.InvocationID = st.MainPID, st.ControlGroup, st.InvocationID
	// The observer spawns the shim only after its go byte, so it is served,
	// on the job's pid, before the shim's handshake can begin.
	if l.observer != nil {
		s.Observer.serve(l.observer, int(st.MainPID))
	}
	// sign.sock exists before go lets the agent run; it answers once the
	// receipt is recorded (door.serve in handle).
	if s.Signer != nil {
		d, err := s.Signer.open(context.WithoutCancel(ctx), s.Units, *l)
		if err != nil {
			return CodeStart, err
		}
		l.door = d
	}
	if err := s.Handshake.Run(ctx, *l); err != nil {
		if errors.Is(err, ErrReceipt) {
			return CodeReceipt, err
		}
		if errors.Is(err, ErrAgentImage) {
			return CodeAgentImage, err
		}
		return CodeHandshake, err
	}
	return "", nil
}

// register enters a launch the platform holds a receipt for into the
// registry and starts its tracker. The tracker outlives the request; it ends
// when the invocation does or the bus closes.
func (s *Server) register(ctx context.Context, l Launch, release func()) *live {
	e := &live{Launch: l, done: make(chan struct{}), release: release}
	s.mu.Lock()
	if s.live == nil {
		s.live = map[string]*live{}
	}
	s.live[l.User] = e
	s.mu.Unlock()
	go s.track(context.WithoutCancel(ctx), e)
	return e
}

// track waits for e's invocation to end. It reads the unit once after the
// watch is in place, so an end before it is not missed, and again on every
// property change. An inactive or failed unit still on e's invocation (or on
// none) ended, with the main process's status; any other invocation means
// e's end was not seen, so how it ended is unknown.
func (s *Server) track(ctx context.Context, e *live) {
	defer s.drop(e)
	poke, stop, err := s.Units.Watch(ctx, e.User)
	if err != nil {
		return
	}
	defer stop()
	recheck := time.NewTicker(trackRecheck)
	defer recheck.Stop()
	for {
		if st, err := s.Units.State(ctx, e.User); err == nil && e.judge(st) {
			return
		}
		select {
		case _, ok := <-poke:
			if !ok {
				return
			}
		case <-recheck.C:
		}
	}
}

// judge reports whether st ends e's tracking, setting e.end when the end
// is e's own invocation's and systemd recorded how its main process ended.
func (e *live) judge(st UnitState) bool {
	ended := st.ActiveState == stateInactive || st.ActiveState == "failed"
	if st.InvocationID != e.InvocationID && (!ended || st.InvocationID != "") {
		return true // another invocation: e's end was not seen
	}
	if !ended {
		return false
	}
	if status, ok := exitStatus(st); ok {
		e.end = &nodeevidence.LaunchEnded{Type: nodeevidence.MsgLaunchEnded, LaunchID: e.ID,
			EndedAt: time.Now().UTC(), ExitStatus: status, Collections: []string{}}
	}
	return true
}

// exitStatus is the main process's exit code, or 128 plus the signal that
// killed it; false when systemd records no end of a main process.
func exitStatus(st UnitState) (int, bool) {
	switch c, n := st.ExecMainCode, int(st.ExecMainStatus); {
	case c == 1 && n >= 0 && n <= 255: // CLD_EXITED
		return n, true
	case (c == 2 || c == 3) && n > 0 && n < 128: // CLD_KILLED, CLD_DUMPED
		return 128 + n, true
	}
	return 0, false
}

// registered is user's registry entry, or nil.
func (s *Server) registered(user string) *live {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live[user]
}

// drop removes e from the registry, unless a later launch already replaced
// it, and releases anyone waiting on its end.
func (s *Server) drop(e *live) {
	if e.release != nil {
		e.release() // the tracker has read its last state
	}
	s.mu.Lock()
	if s.live[e.User] == e {
		delete(s.live, e.User)
	}
	s.mu.Unlock()
	e.door.close() // returns once nothing is being signed, so the list below is final
	if e.end != nil {
		e.end.Collections = e.door.signed()
	}
	if e.observer != nil && s.Observer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		e.privilege, e.privilegeErr = s.Observer.close(ctx, e.Launch)
		cancel()
	}
	close(e.done)
}

// Serve accepts connections until ctx ends: one request line in, one result line out.
func (s *Server) Serve(ctx context.Context, ln *net.UnixListener) error {
	return serveCapped(ctx, ln, s.maxLaunchConns(), s.answerBusy, func(c net.Conn, release func()) {
		if uc, ok := c.(*net.UnixConn); ok {
			s.serveConn(ctx, uc, release)
			return
		}
		_ = c.Close()
	})
}

func (s *Server) maxLaunchConns() int {
	if s.MaxLaunchConns > 0 {
		return s.MaxLaunchConns
	}
	return DefaultMaxLaunchConns
}

// answerBusy refuses a connection over the cap with node-busy, then drains
// its request so closing does not reset the connection before the client
// reads the refusal. Its time is bounded by busyReplyTimeout.
func (s *Server) answerBusy(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(busyReplyTimeout))
	err := fmt.Errorf("the node is already starting %d launches, its cap; nothing was judged, retry later", s.maxLaunchConns())
	if writeResult(c, refusal(CodeNodeBusy, err)) != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(c, maxRequestBytes+1))
}

func (s *Server) serveConn(ctx context.Context, c *net.UnixConn, release func()) {
	defer func() { _ = c.Close() }()
	peer, err := peerCred(c)
	if err != nil {
		return
	}
	s.serve(ctx, c, peer, release)
}

// serve answers one request on c. With Wait, a launch's connection stays
// open until its invocation ends and then carries launch.ended; when how it
// ended is unknown, the connection closes with nothing more, so the client
// reports an unknown end rather than a status nobody saw. The connection's
// slot is released once the result is written: a --wait connection is
// bounded by the launch registry, not by the cap. release may be nil.
func (s *Server) serve(ctx context.Context, c net.Conn, peer PeerCred, release func()) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var res Result
	var e *live
	req, err := ReadRequest(c)
	if err != nil {
		res = refusal(CodeRequest, err)
	} else {
		hctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		res, e = s.handle(hctx, peer, req)
		cancel()
	}
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := writeResult(c, res); err != nil || e == nil || !req.Wait {
		return
	}
	if release != nil {
		release()
	}
	select {
	case <-e.done:
	case <-ctx.Done():
		return
	}
	if e.end != nil {
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_ = json.NewEncoder(c).Encode(e.end)
	}
}
