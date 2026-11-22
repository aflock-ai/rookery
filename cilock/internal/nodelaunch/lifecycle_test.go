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
	"io"
	"net"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

const (
	invocation1 = "0123456789abcdef0123456789abcdef"
	invocation2 = "fedcba9876543210fedcba9876543210"
)

// waitLaunch runs one request through serve on a pipe and returns the
// client's reader after the launch.result line, plus serve's completion.
func waitLaunch(t *testing.T, s *Server, wait bool) (*bufio.Reader, <-chan struct{}) {
	t.Helper()
	srv, cli := net.Pipe()
	t.Cleanup(func() { _ = cli.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = srv.Close() }()
		s.serve(context.Background(), srv, PeerCred{}, nil)
	}()
	req := request()
	req.Wait = wait
	require.NoError(t, json.NewEncoder(cli).Encode(req))
	_ = cli.SetReadDeadline(time.Now().Add(eventWait))
	r := bufio.NewReader(cli)
	var res Result
	line, err := r.ReadBytes('\n')
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(line, &res))
	require.Nil(t, res.Refusal)
	return r, done
}

func ended(active string, inv string, code, status int32) UnitState {
	return UnitState{ActiveState: active, InvocationID: inv, ExecMainCode: code, ExecMainStatus: status}
}

// --wait gets launch.ended once the invocation the receipt names ends, with
// the exit code or 128 plus the signal, and collections present as [].
// systemd may clear the id of an inactive unit; that is still this end.
func TestWaitCarriesTheEndOfTheReceiptsInvocation(t *testing.T) {
	for _, tc := range []struct {
		end  UnitState
		want int
	}{
		{ended("inactive", invocation1, 1, 0), 0},
		{ended("failed", invocation1, 1, 3), 3},
		{ended("failed", invocation1, 2, 9), 137},
		{ended("failed", invocation1, 3, 6), 134},
		{ended("inactive", "", 1, 0), 0},
	} {
		s, units, _, _ := newServer(t)
		r, done := waitLaunch(t, s, true)
		require.NotNil(t, s.registered(spec.User), "a launch is registered until its invocation ends")
		units.then(tc.end)
		line, err := r.ReadBytes('\n')
		require.NoError(t, err)
		require.Contains(t, string(line), `"collections":[]`, "present even when the node signed none")
		var e nodeevidence.LaunchEnded
		require.NoError(t, json.Unmarshal(line, &e))
		require.Equal(t, nodeevidence.MsgLaunchEnded, e.Type)
		require.Equal(t, "launch-1", e.LaunchID)
		require.Equal(t, tc.want, e.ExitStatus)
		require.WithinDuration(t, time.Now(), e.EndedAt, 5*time.Second)
		_, err = r.ReadBytes('\n')
		require.ErrorIs(t, err, io.EOF, "nothing follows launch.ended")
		<-done
		require.Nil(t, s.registered(spec.User), "the ended launch leaves the registry")
		held, released := units.holds()
		require.Equal(t, []int{1, 1}, []int{held, released}, "the unit is held until its end is read, then released")
		require.True(t, units.readHeld(), "the end was read while the unit was still held")
	}
}

// An end the node did not see is never reported as a status: another
// invocation, a lost subscription, a watch that could not start, or a main
// process systemd records no exit for each close the connection after the
// result, so the client reports the end as unknown.
func TestAnEndTheNodeDidNotSeeSendsNothing(t *testing.T) {
	for name, after := range map[string]func(*fakeUnits){
		"another invocation, active": func(u *fakeUnits) { u.then(ended("active", invocation2, 0, 0)) },
		"another invocation, ended":  func(u *fakeUnits) { u.then(ended("failed", invocation2, 1, 0)) },
		"no main process exit":       func(u *fakeUnits) { u.then(ended("failed", invocation1, 0, 0)) },
		"signal out of range":        func(u *fakeUnits) { u.then(ended("failed", invocation1, 2, 200)) },
		"bus closed":                 func(u *fakeUnits) { u.endBus() },
	} {
		s, units, _, _ := newServer(t)
		r, done := waitLaunch(t, s, true)
		after(units)
		_, err := r.ReadBytes('\n')
		require.ErrorIs(t, err, io.EOF, name)
		<-done
		require.Nil(t, s.registered(spec.User), name)
		held, released := units.holds()
		require.Equal(t, []int{1, 1}, []int{held, released}, name)
	}
	s, units, _, _ := newServer(t)
	units.watchErr = errors.New("system bus closed")
	r, done := waitLaunch(t, s, true)
	_, err := r.ReadBytes('\n')
	require.ErrorIs(t, err, io.EOF, "a launch that cannot be watched")
	<-done
}

// Without --wait the connection ends at the result, and the launch stays
// registered while its unit runs.
func TestWithoutWaitTheConnectionEndsAtTheResult(t *testing.T) {
	s, units, _, _ := newServer(t)
	r, done := waitLaunch(t, s, false)
	_, err := r.ReadBytes('\n')
	require.ErrorIs(t, err, io.EOF)
	<-done
	e := s.registered(spec.User)
	require.NotNil(t, e)
	require.Equal(t, invocation1, e.InvocationID)
	units.then(ended("inactive", invocation1, 1, 0))
	<-e.done
	require.Nil(t, s.registered(spec.User))
	require.Equal(t, 0, e.end.ExitStatus)
}

// A user whose last launch has not been seen to end gets no new launch
// before anything is read or started: a second invocation would let one
// launch's exit be reported for the other.
func TestALaunchWaitsUntilThePreviousEndIsSeen(t *testing.T) {
	s, units, _, _ := newServer(t)
	_, done := waitLaunch(t, s, false)
	<-done
	require.NotNil(t, s.registered(spec.User))
	res := s.Handle(context.Background(), PeerCred{}, request())
	require.NotNil(t, res.Refusal)
	require.Equal(t, CodeBusy, res.Refusal.Code)
	require.Contains(t, res.Refusal.Message, "not been seen to end")
	require.Equal(t, 1, units.started, "no second start")
}

// A node that starts stops every agent unit still running: no session key
// for it survived the node that launched it. A kill that fails is reported
// after the rest are tried, and a list that fails stops nothing.
func TestSweepStopsEveryUnitAStartingNodeFinds(t *testing.T) {
	s, units, _, _ := newServer(t)
	units.running = []string{"agent1", "agent2", "agent3"}
	units.killErr = map[string]error{"agent2": errors.New("access denied")}
	err := s.Sweep(context.Background())
	require.ErrorContains(t, err, "access denied")
	require.Equal(t, []string{"agent1", "agent2", "agent3"}, units.killedUsers)

	s, units, _, _ = newServer(t)
	require.NoError(t, s.Sweep(context.Background()))
	require.Zero(t, units.killed, "nothing running, nothing stopped")

	s, units, _, _ = newServer(t)
	units.running, units.runningErr = []string{"agent1"}, errors.New("bus closed")
	require.ErrorContains(t, s.Sweep(context.Background()), "bus closed")
	require.Zero(t, units.killed)
}
