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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

// stateUnits answers State with one fixed state; the door reads nothing else.
type stateUnits struct {
	unitManager
	st UnitState
}

func (u stateUnits) State(context.Context, string) (UnitState, error) { return u.st, nil }

// checkedUnits closes checked when the door reads the unit, the last peer check.
type checkedUnits struct {
	stateUnits
	checked chan struct{}
}

func (u checkedUnits) State(ctx context.Context, user string) (UnitState, error) {
	close(u.checked)
	return u.stateUnits.State(ctx, user)
}

type countingBackend struct{ calls atomic.Int32 }

func (b *countingBackend) Sign(context.Context, nodesigner.Launch, string, []byte) ([]byte, string, *nodeevidence.Refusal) {
	b.calls.Add(1)
	return []byte("{}"), "g", nil
}

const doorCgroup = "/system.slice/cilock-agent@agent1.service"

func doorLaunch() Launch {
	return Launch{ID: "launch-1", User: "agent1", UID: os.Getuid(), ControlGroup: doorCgroup, InvocationID: invocation1}
}

func fixedProc(cg string) Proc {
	return Proc{
		StartTime: func(int) (string, error) { return "100", nil },
		Cgroup:    func(int) (string, error) { return cg, nil },
	}
}

// openDoor opens a door for l in a temp dir and returns its socket path.
func openDoor(t *testing.T, sd *SignerDoor, units unitManager, l Launch) (*door, string) {
	t.Helper()
	path := testhome.SocketPath(t, "sign.sock")
	sd.SocketPath = func(string) string { return path }
	ctx, cancel := context.WithCancel(context.Background())
	dr, err := sd.open(ctx, units, l)
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); dr.close() })
	return dr, path
}

// ask sends one sign line and returns the answer line's refusal code, or "".
func ask(t *testing.T, path, line string) (string, []byte) {
	t.Helper()
	c, err := net.Dial("unix", path)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(eventWait))
	_, err = c.Write([]byte(line + "\n"))
	require.NoError(t, err)
	b, err := bufio.NewReader(c).ReadBytes('\n')
	require.NoError(t, err)
	var res nodeevidence.SignResult
	if json.Unmarshal(b, &res) == nil && res.Refusal != nil {
		return res.Refusal.Code, b
	}
	return "", b
}

// refusedCode connects and reads the refusal without sending anything. A
// peer that is not the launch is answered and closed before any request is
// read, so writing first would race that close: the write can fail with
// EPIPE, and on Linux a close with the request still unread resets the
// connection.
func refusedCode(t *testing.T, path string) string {
	t.Helper()
	c, err := net.Dial("unix", path)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(eventWait))
	b, err := bufio.NewReader(c).ReadBytes('\n')
	require.NoError(t, err)
	var res nodeevidence.SignResult
	require.NoError(t, json.Unmarshal(b, &res))
	require.NotNil(t, res.Refusal, "a refused peer gets a refusal, got %s", b)
	return res.Refusal.Code
}

func readyServer(b nodesigner.Backend) *nodesigner.Server {
	return &nodesigner.Server{Launch: nodesigner.Launch{ID: "launch-1", ReceiptGitoid: "aa", Principal: "spiffe://td/tenant/t/agent/a"},
		Backend: b, MaxStatementBytes: 1 << 16}
}

func TestSignDoorAnswersTheLaunchsOwnPeer(t *testing.T) {
	sd := &SignerDoor{Proc: fixedProc(doorCgroup)}
	dr, path := openDoor(t, sd, stateUnits{st: UnitState{ActiveState: "active", InvocationID: invocation1}}, doorLaunch())
	dr.serve(readyServer(&countingBackend{}))
	code, b := ask(t, path, `{"type":"sign.info"}`)
	require.Empty(t, code)
	var info nodeevidence.SignInfo
	require.NoError(t, json.Unmarshal(b, &info))
	require.Equal(t, "launch-1", info.LaunchID)
}

func TestSignDoorRefusesAPeerThatIsNotTheLaunch(t *testing.T) {
	active := UnitState{ActiveState: "active", InvocationID: invocation1}
	var reads atomic.Int32
	cases := []struct {
		name  string
		proc  Proc
		units UnitState
		uid   int
		code  string
	}{
		{"another uid", fixedProc(doorCgroup), active, os.Getuid() + 1, nodeevidence.RefuseSignerPeer},
		{"another cgroup", fixedProc("/user.slice/session-1.scope"), active, os.Getuid(), nodeevidence.RefuseSignerPeer},
		{"a cgroup prefix of the unit's", fixedProc(doorCgroup + "/child"), active, os.Getuid(), nodeevidence.RefuseSignerPeer},
		{"pid reused between reads", Proc{
			StartTime: func(int) (string, error) { return strconv.Itoa(int(reads.Add(1))), nil },
			Cgroup:    func(int) (string, error) { return doorCgroup, nil },
		}, active, os.Getuid(), nodeevidence.RefuseSignerPeer},
		{"proc unreadable", Proc{
			StartTime: func(int) (string, error) { return "", errors.New("gone") },
			Cgroup:    func(int) (string, error) { return doorCgroup, nil },
		}, active, os.Getuid(), nodeevidence.RefuseSignerPeer},
		{"a new invocation", fixedProc(doorCgroup), UnitState{ActiveState: "active", InvocationID: invocation2}, os.Getuid(), nodeevidence.RefuseSignerLaunchEnded},
		{"the unit stopped", fixedProc(doorCgroup), UnitState{ActiveState: "deactivating", InvocationID: invocation1}, os.Getuid(), nodeevidence.RefuseSignerLaunchEnded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &countingBackend{}
			l := doorLaunch()
			l.UID = tc.uid
			dr, path := openDoor(t, &SignerDoor{Proc: tc.proc}, stateUnits{st: tc.units}, l)
			dr.serve(readyServer(b))
			require.Equal(t, tc.code, refusedCode(t, path), "answered before any request is sent")
			require.Zero(t, b.calls.Load())
		})
	}
}

// A connection before the receipt waits for it; a door closed without one refuses.
func TestSignDoorWaitsForTheReceiptAndRefusesWithoutOne(t *testing.T) {
	units := stateUnits{st: UnitState{ActiveState: "active", InvocationID: invocation1}}
	checked := make(chan struct{})
	dr, path := openDoor(t, &SignerDoor{Proc: fixedProc(doorCgroup)}, checkedUnits{units, checked}, doorLaunch())
	got := make(chan string, 1)
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			got <- err.Error()
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte(`{"type":"sign.info"}` + "\n"))
		b, _ := bufio.NewReader(c).ReadBytes('\n')
		got <- string(b)
	}()
	<-checked // the peer passed its checks, so it is waiting for the receipt
	dr.serve(readyServer(&countingBackend{}))
	require.Contains(t, <-got, `"type":"sign.info.result"`)

	dr2, path2 := openDoor(t, &SignerDoor{Proc: fixedProc(doorCgroup)}, units, doorLaunch())
	dr2.close()
	_, err := net.Dial("unix", path2)
	require.Error(t, err, "a closed door unlinks its socket")
}

// The socket exists before the handshake sends go, and is gone once the
// launch's invocation ends.
func TestSignDoorLivesFromBeforeGoUntilTheInvocationEnds(t *testing.T) {
	s, units, _, _ := newServer(t)
	path := testhome.SocketPath(t, "sign.sock")
	s.Signer = &SignerDoor{SocketPath: func(string) string { return path }, Backend: &countingBackend{}, MaxStatementBytes: 1 << 16}
	seen := false
	s.Handshake = handshakeFunc(func(l Launch) error {
		_, err := os.Stat(path)
		seen = err == nil
		*l.receipt = fakeIssued
		return nil
	})
	res := s.Handle(context.Background(), PeerCred{}, request())
	require.Nil(t, res.Refusal)
	require.True(t, seen, "sign.sock exists before go")
	e := s.registered(spec.User)
	require.NotNil(t, e)
	require.Equal(t, strings.Repeat("f", 64), e.door.srv.Launch.ReceiptGitoid,
		"the door binds the bare hex a collection's launch-receipt subject carries")
	units.then(ended("inactive", invocation1, 1, 0))
	<-e.done
	_, err := os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist, "sign.sock is removed when the launch ends")
}

// The host readers parse this process's own /proc the way the door reads a peer's.
func TestProcReadersParseThisProcess(t *testing.T) {
	a, err := procStartTime(os.Getpid())
	require.NoError(t, err)
	b, err := procStartTime(os.Getpid())
	require.NoError(t, err)
	require.Equal(t, a, b, "a live process keeps its start time")
	require.NotEmpty(t, a)
	if cg, err := procCgroup(os.Getpid()); err == nil {
		require.True(t, len(cg) > 0 && cg[0] == '/', "a cgroup v2 path, got %q", cg)
	}
}

type handshakeFunc func(Launch) error

func (f handshakeFunc) Run(_ context.Context, l Launch) error { return f(l) }
