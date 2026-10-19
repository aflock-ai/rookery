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
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

type fakeUnits struct {
	states          []UnitState // returned in order; the last repeats
	startErr        error
	started, killed int
	killCtxErr      error // the Kill ctx's Err() when Kill was called
}

func (u *fakeUnits) State(context.Context, string) (UnitState, error) {
	st := u.states[0]
	if len(u.states) > 1 {
		u.states = u.states[1:]
	}
	return st, nil
}
func (u *fakeUnits) Start(context.Context, string) error { u.started++; return u.startErr }
func (u *fakeUnits) Kill(ctx context.Context, _ string) error {
	u.killed++
	u.killCtxErr = ctx.Err()
	return nil
}

type fakeHandshake struct {
	got Launch
	err error
}

func (h *fakeHandshake) Run(_ context.Context, l Launch) error { h.got = l; return h.err }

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
	units, hs := &fakeUnits{states: []UnitState{idle, running}}, &fakeHandshake{}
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
	require.Equal(t, Result{LaunchID: "launch-1", MainPID: 4242}, res)
	require.Equal(t, []int{1, 0}, []int{units.started, units.killed}, "started, killed")
	dropinPath, _ := nodeunit.DropInPath(spec.User)
	want, err := nodeunit.NewProfile(spec.User, files[nodeunit.TemplatePath], []nodeunit.DropInFile{{Path: dropinPath, Content: files[dropinPath]}})
	require.NoError(t, err)
	require.Equal(t, Launch{
		ID: "launch-1", Requester: PeerCred{PID: 7, UID: 1000, GID: 1000}, User: "agent1", UID: 1500,
		Argv: []string{"/usr/bin/true"}, Profile: want, MainPID: 4242, ControlGroup: "/system.slice/cilock-agent@agent1.service",
	}, hs.got)
}

// A refusal before the start leaves the unit untouched; a failure after it kills the unit.
func TestHandleRefusesBeforeStartAndKillsAfterIt(t *testing.T) {
	dropinPath, _ := nodeunit.DropInPath(spec.User)
	for name, tc := range map[string]struct {
		mutate      func(*Server, *fakeUnits, *fakeHandshake, map[string][]byte, *Request)
		started     int
		killed      int
		refusalPart string
	}{
		"unit left active by a node that exited": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.states[0].ActiveState = "active"
		}, 0, 0, "not inactive"},
		"unit activating": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.states[0].ActiveState = "activating"
		}, 0, 0, "not inactive"},
		"edited template": {func(_ *Server, _ *fakeUnits, _ *fakeHandshake, f map[string][]byte, _ *Request) {
			f[nodeunit.TemplatePath] = append(f[nodeunit.TemplatePath], '\n')
		}, 0, 0, "published"},
		"extra drop-in": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, f map[string][]byte, _ *Request) {
			u.states[0].DropIns = append(u.states[0].DropIns, "/etc/systemd/system/service.d/x.conf")
			f["/etc/systemd/system/service.d/x.conf"] = []byte("[Service]\n")
		}, 0, 0, "drop-ins"},
		"unreadable dropin": {func(_ *Server, _ *fakeUnits, _ *fakeHandshake, f map[string][]byte, _ *Request) {
			delete(f, dropinPath)
		}, 0, 0, "reading"},
		"needs daemon-reload": {func(s *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.states[0].NeedReload = true
			s.ReadFile = func(p string) ([]byte, error) { t.Errorf("read %s before refusing", p); return nil, os.ErrNotExist }
		}, 0, 0, "daemon-reload"},
		"other workspace": {func(_ *Server, _ *fakeUnits, _ *fakeHandshake, _ map[string][]byte, r *Request) {
			r.Workspace = "/srv/agents/other"
		}, 0, 0, "workspace"},
		"system uid": {func(s *Server, _ *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			s.LookupUID = func(string) (int, error) { return 999, nil }
		}, 0, 0, "uid"},
		"no uid": {func(s *Server, _ *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			s.LookupUID = func(string) (int, error) { return 0, errors.New("nss") }
		}, 0, 0, "uid"},
		"start job failed": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.startErr = errors.New("job result \"failed\"")
		}, 1, 1, "failed"},
		"start not queued": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.startErr = fmt.Errorf("StartUnit: %w: unit masked", ErrNotQueued)
		}, 1, 0, "not queued"},
		"start outcome unknown": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.startErr = fmt.Errorf("start: %w: %w", ErrOutcomeUnknown, context.DeadlineExceeded)
		}, 1, 1, "unknown"},
		"no main pid": {func(_ *Server, u *fakeUnits, _ *fakeHandshake, _ map[string][]byte, _ *Request) {
			u.states[1].MainPID = 0
		}, 1, 1, "main pid"},
		"handshake fails": {func(_ *Server, _ *fakeUnits, h *fakeHandshake, _ map[string][]byte, _ *Request) {
			h.err = errors.New("shim peer is not the main pid")
		}, 1, 1, "main pid"},
	} {
		s, units, hs, files := newServer(t)
		req := request()
		tc.mutate(s, units, hs, files, &req)
		res := s.Handle(context.Background(), PeerCred{}, req)
		require.Contains(t, res.Refusal, tc.refusalPart, name)
		require.Empty(t, res.LaunchID, name)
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
	require.Contains(t, s.Handle(ctx, PeerCred{}, request()).Refusal, "unknown")
	require.Equal(t, 1, units.killed)
	require.NoError(t, units.killCtxErr)
}

// A request that names no workspace launches in the one the agent's drop-in names.
func TestHandleTakesAnEmptyWorkspaceFromTheDropIn(t *testing.T) {
	s, units, hs, _ := newServer(t)
	req := request()
	req.Workspace = ""
	res := s.Handle(context.Background(), PeerCred{}, req)
	require.Empty(t, res.Refusal)
	require.Equal(t, 1, units.started)
	require.Equal(t, "launch-1", hs.got.ID)
}

func TestHandleRefusesASecondLaunchForTheSameAgent(t *testing.T) {
	s, units, _, _ := newServer(t)
	s.busy.Store(spec.User, struct{}{})
	require.Contains(t, s.Handle(context.Background(), PeerCred{}, request()).Refusal, "already in progress")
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
	sock := filepath.Join(t.TempDir(), "n.sock")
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
