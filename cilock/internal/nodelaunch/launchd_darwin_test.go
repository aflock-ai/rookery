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

// jade:ring local

package nodelaunch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeLaunchctl answers `launchctl print system/<label>` from a queue of
// job readings (the last repeats) and records every call.
type fakeLaunchctl struct {
	mu     sync.Mutex
	prints []string
	system string // `launchctl print system`
	calls  [][]string
	err    error
}

func (f *fakeLaunchctl) run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, args)
	if f.err != nil {
		return nil, f.err
	}
	switch {
	case len(args) == 2 && args[0] == "print" && args[1] == "system":
		return []byte(f.system), nil
	case len(args) == 2 && args[0] == "print":
		out := f.prints[0]
		if len(f.prints) > 1 {
			f.prints = f.prints[1:]
		}
		return []byte(out), nil
	}
	return nil, nil
}

const box1 = "com.testifysec.cilock-agent.agent1"

func jobPrint(label, state string, pid, runs int, user string) string {
	pidLine := ""
	if pid > 0 {
		pidLine = fmt.Sprintf("\tpid = %d\n", pid)
	}
	return fmt.Sprintf("system/%s = {\n\tstate = %s\n%s\truns = %d\n\tusername = %s\n}\n", label, state, pidLine, runs, user)
}

// closer is a connected start socket whose Close answers err.
type closer struct{ err error }

func (c closer) Close() error { return c.err }

func newLaunchd(f *fakeLaunchctl) *Launchd {
	return &Launchd{Run: f.run, Dial: func(context.Context, string) (io.Closer, error) { return closer{}, nil },
		Poll: time.Millisecond, Within: 200 * time.Millisecond}
}

func TestLaunchdStateNamesTheInvocationByLabelAndRuns(t *testing.T) {
	f := &fakeLaunchctl{prints: []string{jobPrint(box1, "running", 901, 3, "agent1")}}
	st, err := newLaunchd(f).State(context.Background(), "agent1")
	require.NoError(t, err)
	require.Equal(t, UnitState{ActiveState: "active", MainPID: 901, InvocationID: box1 + "#3"}, st)
	require.Equal(t, [][]string{{"print", "system/" + box1}}, f.calls)

	f = &fakeLaunchctl{prints: []string{jobPrint(box1, "not running", 0, 3, "agent1")}}
	st, err = newLaunchd(f).State(context.Background(), "agent1")
	require.NoError(t, err)
	require.Equal(t, UnitState{ActiveState: "inactive", InvocationID: box1 + "#3"}, st)
}

func TestLaunchdStateRefusesAJobItCannotStandBehind(t *testing.T) {
	for name, f := range map[string]*fakeLaunchctl{
		"another user's job":     {prints: []string{jobPrint(box1, "running", 901, 1, "root")}},
		"another label's output": {prints: []string{jobPrint(box1+"x", "running", 901, 1, "agent1")}},
		"launchctl fails":        {err: errors.New("Could not find service")},
	} {
		_, err := newLaunchd(f).State(context.Background(), "agent1")
		require.Error(t, err, name)
	}
	_, err := newLaunchd(&fakeLaunchctl{}).State(context.Background(), "Agent 1")
	require.Error(t, err, "a user outside nodeunit's names")
}

// Start connects the start socket, then waits for a run newer than the one
// read before the connect: a job already running is not this start.
func TestLaunchdStartWaitsForANewRun(t *testing.T) {
	f := &fakeLaunchctl{prints: []string{
		jobPrint(box1, "not running", 0, 3, "agent1"), // before the connect
		jobPrint(box1, "not running", 0, 3, "agent1"),
		jobPrint(box1, "running", 950, 4, "agent1"),
	}}
	l := newLaunchd(f)
	var dialed string
	l.Dial = func(_ context.Context, p string) (io.Closer, error) { dialed = p; return closer{}, nil }
	require.NoError(t, l.Start(context.Background(), "agent1"))
	require.Equal(t, "/var/db/cilockd-box/agent1.start.sock", dialed)
}

func TestLaunchdStartFailures(t *testing.T) {
	f := &fakeLaunchctl{prints: []string{jobPrint(box1, "not running", 0, 3, "agent1")}}
	l := newLaunchd(f)
	l.Dial = func(context.Context, string) (io.Closer, error) { return nil, errors.New("connection refused") }
	require.ErrorIs(t, l.Start(context.Background(), "agent1"), ErrNotQueued, "no connect, so launchd started nothing")

	// The connect is what starts the job, so a failure after it, closing
	// the socket included, may leave one running: never ErrNotQueued, so
	// Handle kills it (Codex on #15475, #15478).
	f = &fakeLaunchctl{prints: []string{jobPrint(box1, "not running", 0, 3, "agent1")}}
	l = newLaunchd(f)
	l.Dial = func(context.Context, string) (io.Closer, error) { return closer{errors.New("close failed")}, nil }
	err := l.Start(context.Background(), "agent1")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNotQueued, "connected: the job may have started")

	f = &fakeLaunchctl{prints: []string{jobPrint(box1, "running", 900, 3, "agent1")}}
	require.ErrorIs(t, newLaunchd(f).Start(context.Background(), "agent1"), ErrNotQueued,
		"a box already running is not started again, and nothing was connected")

	f = &fakeLaunchctl{prints: []string{jobPrint(box1, "not running", 0, 3, "agent1")}}
	err = newLaunchd(f).Start(context.Background(), "agent1")
	require.Error(t, err, "connected, but no new run within the bound")
	require.NotErrorIs(t, err, ErrNotQueued, "the job may have started: the caller kills it")

	f = &fakeLaunchctl{prints: []string{
		jobPrint(box1, "not running", 0, 3, "agent1"),
		jobPrint(box1, "not running", 0, 4, "agent1"), // a run that already ended
	}}
	err = newLaunchd(f).Start(context.Background(), "agent1")
	require.Error(t, err, "a new run that is not running has no pid to read back")
	require.NotErrorIs(t, err, ErrNotQueued)
}

func TestLaunchdKillSendsSIGKILLToTheJob(t *testing.T) {
	f := &fakeLaunchctl{}
	require.NoError(t, newLaunchd(f).Kill(context.Background(), "agent1"))
	require.Equal(t, [][]string{{"kill", "SIGKILL", "system/" + box1}}, f.calls)
}

func TestLaunchdRunningListsLiveBoxesOnly(t *testing.T) {
	f := &fakeLaunchctl{system: "system = {\n\tservices = {\n" +
		"\t\t     901      - \tcom.testifysec.cilock-agent.agent1\n" +
		"\t\t       0      - \tcom.testifysec.cilock-agent.agent2\n" +
		"\t\t     902      - \tcom.testifysec.cilock-agentx.agent3\n" +
		"\t\t     903      - \tcom.apple.lskdd\n" +
		"\t}\n}\n"}
	users, err := newLaunchd(f).Running(context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{"agent1"}, users)

	f.system = "gui/501 = {\n}\n"
	_, err = newLaunchd(f).Running(context.Background())
	require.Error(t, err, "an unreadable list is never an empty one")
}

func TestLaunchdWatchPokesUntilStopped(t *testing.T) {
	l := newLaunchd(&fakeLaunchctl{})
	l.WatchEvery = time.Millisecond
	poke, stop, err := l.Watch(context.Background(), "agent1")
	require.NoError(t, err)
	<-poke
	stop()
	for range poke { // closed once stopped
	}
}
