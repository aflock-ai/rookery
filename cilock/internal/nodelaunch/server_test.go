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

// jade:ring local

package nodelaunch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

type fakeUnits struct {
	mu              sync.Mutex
	states          []UnitState // returned in order; the last repeats
	startErr        error
	started, killed int
	killCtxErr      error     // the Kill ctx's Err() when Kill was called
	startAt         time.Time // when Start was called
	poke            chan struct{}
	pokeClosed      sync.Once
	watchErr        error
	running         []string // what Running reports
	runningErr      error
	killedUsers     []string
	killErr         map[string]error
	holdErr         error
	held, released  int
	heldBeforeStart bool // Hold was called before Start
	lastReadHeld    bool // the unit was held when State was last read
}

// endBus closes the watch channel, as the subscription ending does.
func (u *fakeUnits) endBus() { u.pokeClosed.Do(func() { close(u.poke) }) }

func (u *fakeUnits) State(context.Context, string) (UnitState, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.lastReadHeld = u.held > u.released
	st := u.states[0]
	if len(u.states) > 1 {
		u.states = u.states[1:]
	}
	return st, nil
}
func (u *fakeUnits) Hold(context.Context, string) (func(), error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.holdErr != nil {
		return nil, u.holdErr
	}
	u.held++
	u.heldBeforeStart = u.started == 0
	return func() { u.mu.Lock(); u.released++; u.mu.Unlock() }, nil
}
func (u *fakeUnits) holds() (held, released int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.held, u.released
}
func (u *fakeUnits) readHeld() bool { u.mu.Lock(); defer u.mu.Unlock(); return u.lastReadHeld }
func (u *fakeUnits) Start(context.Context, string) error {
	u.started++
	u.startAt = time.Now()
	return u.startErr
}
func (u *fakeUnits) Kill(ctx context.Context, user string) error {
	u.killed++
	u.killCtxErr = ctx.Err()
	u.killedUsers = append(u.killedUsers, user)
	return u.killErr[user]
}
func (u *fakeUnits) Running(context.Context) ([]string, error) { return u.running, u.runningErr }
func (u *fakeUnits) Watch(context.Context, string) (<-chan struct{}, func(), error) {
	return u.poke, func() {}, u.watchErr
}

// then queues states for the tracker and pokes it once; the poke is
// buffered, as Watch's is, so it never waits on a tracker that already ended.
func (u *fakeUnits) then(states ...UnitState) {
	u.mu.Lock()
	u.states = states
	u.mu.Unlock()
	u.poke <- struct{}{}
}

// fakeHandshake stands in for the shim exchange; unless noReceipt, a nil err
// means OnHello issued a receipt, as CtlHandshake with Receipts does.
type fakeHandshake struct {
	got       Launch
	err       error
	noReceipt bool
}

var fakeIssued = issued{gitoid: "gitoid:blob:sha256:" + strings.Repeat("f", 64), envelope: []byte("{}"), nodeKey: []byte{1}}

func (h *fakeHandshake) Run(_ context.Context, l Launch) error {
	h.got = l
	if h.err == nil && !h.noReceipt && l.receipt != nil {
		*l.receipt = fakeIssued
	}
	return h.err
}

var spec = nodeunit.AgentSpec{User: "agent1", Workspace: "/srv/agents/agent1"}

func newServer(t *testing.T) (*Server, *fakeUnits, *fakeHandshake, map[string][]byte) {
	t.Helper()
	dropin, err := nodeunit.RenderDropIn(spec)
	require.NoError(t, err)
	dropinPath, _ := nodeunit.DropInPath(spec.User)
	files := map[string][]byte{nodeunit.TemplatePath: []byte(nodeunit.Template), dropinPath: []byte(dropin)}
	idle := UnitState{Fragment: nodeunit.TemplatePath, DropIns: []string{dropinPath}, ActiveState: "inactive"}
	running := idle
	running.ActiveState, running.MainPID, running.ControlGroup = "active", 4242, "/system.slice/cilock-agent@agent1.service"
	running.InvocationID = invocation1
	units, hs := &fakeUnits{states: []UnitState{idle, running}, poke: make(chan struct{}, 1)}, &fakeHandshake{}
	t.Cleanup(units.endBus) // ends every tracker the test started
	s := &Server{
		Units: units, Handshake: hs,
		ReadFile: func(p string) ([]byte, error) {
			if b, ok := files[p]; ok {
				return b, nil
			}
			return nil, os.ErrNotExist
		},
		LookupUID: func(string) (int, error) { return 1500, nil },
		NewID:     func() string { return "launch-1" },
	}
	return s, units, hs, files
}

func request() Request {
	return Request{Type: "launch.request", User: spec.User, Argv: []string{"/usr/bin/true"}, Workspace: spec.Workspace}
}

func TestHandleStartsTheUnitAndHandsTheShimTheHashedBoundary(t *testing.T) {
	s, units, hs, files := newServer(t)
	res := s.Handle(context.Background(), PeerCred{PID: 7, UID: 1000, GID: 1000}, request())
	require.Equal(t, Result{Type: nodeevidence.MsgLaunchResult, LaunchID: "launch-1", ReceiptGitoid: fakeIssued.gitoid,
		ReceiptDSSEB64: "e30=", NodeKeySPKIDERB64: "AQ=="}, res)
	require.Equal(t, []int{1, 0}, []int{units.started, units.killed}, "started, killed")
	dropinPath, _ := nodeunit.DropInPath(spec.User)
	want, err := nodeunit.NewProfile(spec.User, files[nodeunit.TemplatePath], []nodeunit.DropInFile{{Path: dropinPath, Content: files[dropinPath]}})
	require.NoError(t, err)
	got := hs.got
	require.False(t, got.StartedAt.IsZero())
	require.NotNil(t, got.receipt)
	got.StartedAt, got.receipt = time.Time{}, nil
	require.Equal(t, Launch{
		ID: "launch-1", Requester: PeerCred{PID: 7, UID: 1000, GID: 1000}, User: "agent1", UID: 1500,
		Argv: []string{"/usr/bin/true"}, Profile: want, MainPID: 4242, ControlGroup: "/system.slice/cilock-agent@agent1.service",
		InvocationID: invocation1,
	}, got)
}

// A refusal before the start leaves the unit untouched; a failure after it kills the unit.
func TestHandleRefusesBeforeStartAndKillsAfterIt(t *testing.T) {
	dropinPath, _ := nodeunit.DropInPath(spec.User)
	for name, tc := range map[string]struct {
		mutate      func(*Server, *fakeUnits, *fakeHandshake, map[string][]byte, *Request)
		started     int
		killed      int
		refusalPart string
		code        string
	}{
		"unit left active by a node that exited": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.states[0].ActiveState = "active"
		}, 0, 0, "not inactive", CodeUnit},
		"unit activating": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.states[0].ActiveState = "activating"
		}, 0, 0, "not inactive", CodeUnit},
		"edited template": {func(_ *Server, _ *fakeUnits, _ *fakeHandshake, f map[string][]byte, _ *Request) {
			f[nodeunit.TemplatePath] = append(f[nodeunit.TemplatePath], '\n')
		}, 0, 0, "published", CodeUnit},
		"extra drop-in": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, f map[string][]byte, _ *Request) {
			u.states[0].DropIns = append(u.states[0].DropIns, "/etc/systemd/system/service.d/x.conf")
			f["/etc/systemd/system/service.d/x.conf"] = []byte("[Service]\n")
		}, 0, 0, "drop-ins", CodeUnit},
		"unreadable dropin": {func(_ *Server, _ *fakeUnits, _ *fakeHandshake, f map[string][]byte, _ *Request) {
			delete(f, dropinPath)
		}, 0, 0, "reading", CodeUnit},
		"needs daemon-reload": {func(s *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.states[0].NeedReload = true
			s.ReadFile = func(p string) ([]byte, error) { t.Errorf("read %s before refusing", p); return nil, os.ErrNotExist }
		}, 0, 0, "daemon-reload", CodeUnit},
		"other workspace": {func(_ *Server, _ *fakeUnits, _ *fakeHandshake, _ map[string][]byte, r *Request) {
			r.Workspace = "/srv/agents/other"
		}, 0, 0, "workspace", CodeUnit},
		"system uid": {func(s *Server, _ *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			s.LookupUID = func(string) (int, error) { return 999, nil }
		}, 0, 0, "uid", CodeUnit},
		"no uid": {func(s *Server, _ *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			s.LookupUID = func(string) (int, error) { return 0, errors.New("nss") }
		}, 0, 0, "uid", CodeUnit},
		"start job failed": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.startErr = errors.New("job result \"failed\"")
		}, 1, 1, "failed", CodeStart},
		"start not queued": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.startErr = fmt.Errorf("StartUnit: %w: unit masked", ErrNotQueued)
		}, 1, 0, "not queued", CodeStart},
		"start outcome unknown": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.startErr = fmt.Errorf("start: %w: %w", ErrOutcomeUnknown, context.DeadlineExceeded)
		}, 1, 1, "unknown", CodeStart},
		"no main pid": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.states[1].MainPID = 0
		}, 1, 1, "main pid", CodeStart},
		"no invocation": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.states[1].InvocationID = ""
		}, 1, 1, "invocation", CodeStart},
		"handshake fails": {func(_ *Server, _ *fakeUnits, h *fakeHandshake, _ map[string][]byte, _ *Request) {
			h.err = errors.New("shim peer is not the main pid")
		}, 1, 1, "main pid", CodeHandshake},
		"agent ran another image after go": {func(_ *Server, _ *fakeUnits, h *fakeHandshake, _ map[string][]byte, _ *Request) {
			h.err = &ImageViolation{LaunchID: "l", PID: 7, Want: strings.Repeat("a", 40), Got: strings.Repeat("b", 40), Reason: "the pid runs another image"}
		}, 1, 1, "another image", CodeAgentImage},
		"go without a receipt": {func(_ *Server, _ *fakeUnits, h *fakeHandshake, _ map[string][]byte, _ *Request) {
			h.noReceipt = true // a go the caller may not be told about
		}, 1, 1, "receipt", CodeReceipt},
	} {
		s, units, hs, files := newServer(t)
		req := request()
		tc.mutate(s, units, hs, files, &req)
		res := s.Handle(context.Background(), PeerCred{}, req)
		require.NotNil(t, res.Refusal, name)
		require.Equal(t, tc.code, res.Refusal.Code, name)
		require.Contains(t, res.Refusal.Message, tc.refusalPart, name)
		require.Empty(t, res.LaunchID+res.ReceiptGitoid+res.ReceiptDSSEB64+res.NodeKeySPKIDERB64, name)
		require.Equal(t, tc.started, units.started, name)
		require.Equal(t, tc.killed, units.killed, name)
		if tc.started == 0 || tc.refusalPart == "not queued" {
			require.Empty(t, hs.got.ID, "%s: no handshake, so no receipt", name)
		}
	}
}

// The request's ctx may be the deadline that made the outcome unknown; Kill must not inherit it.
func TestHandleKillsOnAFreshContextWhenTheStartOutcomeIsUnknown(t *testing.T) {
	s, units, _, _ := newServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	units.startErr = fmt.Errorf("start: %w: %w", ErrOutcomeUnknown, context.Canceled)
	require.Contains(t, s.Handle(ctx, PeerCred{}, request()).Refusal.Message, "unknown")
	require.Equal(t, 1, units.killed)
	require.NoError(t, units.killCtxErr)
}

// A request that names no workspace launches in the one the agent's drop-in names.
// systemd unloads an instance that exits 0 as soon as nothing references it,
// and a reload reads back no invocation and no exit (#15243). The node holds
// the unit from before its start, so the exit outlives the process, and lets
// go once nothing more will be read: on a refusal after the hold, at once.
func TestHandleHoldsTheUnitFromBeforeItsStartAndReleasesItOnARefusal(t *testing.T) {
	s, units, _, _ := newServer(t)
	units.startErr = fmt.Errorf("start: %w: %w", ErrOutcomeUnknown, context.Canceled)
	require.NotNil(t, s.Handle(context.Background(), PeerCred{}, request()).Refusal)
	require.True(t, units.heldBeforeStart)
	held, released := units.holds()
	require.Equal(t, []int{1, 1}, []int{held, released}, "held, released")

	s, units, _, _ = newServer(t)
	units.startErr = fmt.Errorf("start: %w", ErrNotQueued)
	require.NotNil(t, s.Handle(context.Background(), PeerCred{}, request()).Refusal)
	held, released = units.holds()
	require.Equal(t, []int{1, 1}, []int{held, released}, "held, released")
}

// A node whose polkit rule predates the ref verb cannot hold the unit. The
// launch still runs; its end may then be unknown, as it was before.
func TestHandleLaunchesWhenTheUnitCannotBeHeld(t *testing.T) {
	s, units, _, _ := newServer(t)
	units.holdErr = errors.New("access denied")
	res := s.Handle(context.Background(), PeerCred{}, request())
	require.Nil(t, res.Refusal)
	require.Equal(t, 1, units.started)
}

func TestHandleTakesAnEmptyWorkspaceFromTheDropIn(t *testing.T) {
	s, units, hs, _ := newServer(t)
	req := request()
	req.Workspace = ""
	res := s.Handle(context.Background(), PeerCred{}, req)
	require.Nil(t, res.Refusal)
	require.Equal(t, 1, units.started)
	require.Equal(t, "launch-1", hs.got.ID)
}

func TestHandleRefusesASecondLaunchForTheSameAgent(t *testing.T) {
	s, units, _, _ := newServer(t)
	s.busy.Store(spec.User, struct{}{})
	res := s.Handle(context.Background(), PeerCred{}, request())
	require.Equal(t, CodeBusy, res.Refusal.Code)
	require.Contains(t, res.Refusal.Message, "already in progress")
	require.Zero(t, units.started)
}

func TestReadRequestRefusesWhatTheShimWouldHaveToInterpret(t *testing.T) {
	good := `{"type":"launch.request","user":"agent1","argv":["/usr/bin/claude","-p","hi"],"workspace":"/srv/agents/agent1"}` + "\n"
	req, err := ReadRequest(strings.NewReader(good))
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/bin/claude", "-p", "hi"}, req.Argv)
	_, err = ReadRequest(strings.NewReader(strings.Replace(good, `"/srv/agents/agent1"`, `""`, 1)))
	require.NoError(t, err, "an empty workspace means the drop-in's")
	for name, bad := range map[string]string{
		"no newline":     strings.TrimSuffix(good, "\n"),
		"unknown field":  strings.Replace(good, `"type"`, `"uid":0,"type"`, 1),
		"two values":     strings.TrimSuffix(good, "\n") + `{}` + "\n",
		"stray brace":    strings.TrimSuffix(good, "\n") + "}\n",
		"stray bracket":  strings.TrimSuffix(good, "\n") + "]\n",
		"wrong type":     strings.Replace(good, "launch.request", "launch.result", 1),
		"relative argv0": strings.Replace(good, "/usr/bin/claude", "claude", 1),
		"unclean argv0":  strings.Replace(good, "/usr/bin/claude", "/usr/bin/../bin/claude", 1),
		"nul in arg":     strings.Replace(good, `"hi"`, `"h\u0000i"`, 1),
		"empty argv":     strings.Replace(good, `["/usr/bin/claude","-p","hi"]`, `[]`, 1),
		"root agent":     strings.Replace(good, `"agent1"`, `"root"`, 1),
		"bad workspace":  strings.Replace(good, "/srv/agents/agent1", "/home/agent1", 1),
		"oversize":       strings.Replace(good, `"hi"`, `"`+strings.Repeat("a", maxRequestBytes)+`"`, 1),
		"too many args":  strings.Replace(good, `"hi"`, strings.Repeat(`"a",`, maxArgs)+`"hi"`, 1),
	} {
		_, err := ReadRequest(strings.NewReader(bad))
		require.Error(t, err, name)
	}
}

func TestPeerCredIsTheConnectingProcess(t *testing.T) {
	sock := testhome.SocketPath(t, "n.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	require.NoError(t, err)
	defer ln.Close()
	client, err := net.Dial("unix", sock)
	require.NoError(t, err)
	defer client.Close()
	srv, err := ln.AcceptUnix()
	require.NoError(t, err)
	defer srv.Close()
	got, err := peerCred(srv)
	require.NoError(t, err)
	require.Equal(t, PeerCred{PID: os.Getpid(), UID: os.Getuid(), GID: os.Getgid()}, got)
}
