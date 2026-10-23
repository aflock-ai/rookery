// jade:ring local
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

package runnersock

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	runnerUnit = "gitlab-runner.service"
	runnerCG   = "/system.slice/gitlab-runner.service"
	runnerPID  = 4242
)

type fakeUnits struct {
	st  UnitState
	err error
}

func (f fakeUnits) State(context.Context, string) (UnitState, error) { return f.st, f.err }

// fakeProc answers per pid. starts is consumed in order, so a test can make
// the pid's start time change between the two reads (a reused pid).
type fakeProc struct {
	starts []string
	cgroup map[int]string
}

func (f *fakeProc) StartTime(int) (string, error) {
	if len(f.starts) == 0 {
		return "", errors.New("no such process")
	}
	s := f.starts[0]
	if len(f.starts) > 1 {
		f.starts = f.starts[1:]
	}
	return s, nil
}

func (f *fakeProc) Cgroup(pid int) (string, error) {
	cg, ok := f.cgroup[pid]
	if !ok {
		return "", errors.New("no such process")
	}
	return cg, nil
}

func goodAdmission() Admission {
	return Admission{
		Unit:  runnerUnit,
		Units: fakeUnits{st: UnitState{ActiveState: "active", MainPID: runnerPID, ControlGroup: runnerCG}},
		Proc:  &fakeProc{starts: []string{"1000"}, cgroup: map[int]string{runnerPID: runnerCG, 4343: runnerCG, 77: "/system.slice/docker-" + tHex64 + ".scope"}},
	}
}

func TestAdmitTheRunnersMainProcess(t *testing.T) {
	require.NoError(t, goodAdmission().Admit(context.Background(), Peer{PID: runnerPID, UID: 0}))
}

// Each row is an attacker capability section 5.2 must refuse, and each is
// refused as runner-peer before a byte of the request is read.
func TestAdmitRefuses(t *testing.T) {
	cases := map[string]func(*Admission, *Peer){
		// A job process, or any non-root user on the host.
		"wrong uid": func(_ *Admission, p *Peer) { p.UID = 1000 },
		// Host root inside a job container: right uid, a docker scope cgroup.
		"uid 0 in a container cgroup": func(_ *Admission, p *Peer) { p.PID = 77 },
		// Red team H6: a shell-executor job or anything the runner forks lives
		// in the unit's cgroup, but is not its MainPID.
		"second process in the unit's cgroup": func(_ *Admission, p *Peer) { p.PID = 4343 },
		// M7: the runner's pid exited and was reused between the reads.
		"pid reused between reads": func(a *Admission, _ *Peer) {
			a.Proc = &fakeProc{starts: []string{"1000", "2000"}, cgroup: map[int]string{runnerPID: runnerCG}}
		},
		// MainPID matches but the process now sits in another cgroup.
		"main pid in another cgroup": func(a *Admission, _ *Peer) {
			a.Proc = &fakeProc{starts: []string{"1000"}, cgroup: map[int]string{runnerPID: "/system.slice/other.service"}}
		},
		// A user unit's processes control their own delegated subtree.
		"user unit": func(a *Admission, _ *Peer) {
			cg := "/user.slice/user-1000.slice/user@1000.service/app.slice/runner.service"
			a.Units = fakeUnits{st: UnitState{ActiveState: "active", MainPID: runnerPID, ControlGroup: cg}}
			a.Proc = &fakeProc{starts: []string{"1000"}, cgroup: map[int]string{runnerPID: cg}}
		},
		"unit inactive": func(a *Admission, _ *Peer) {
			a.Units = fakeUnits{st: UnitState{ActiveState: "inactive", MainPID: runnerPID, ControlGroup: runnerCG}}
		},
		"unit failed": func(a *Admission, _ *Peer) {
			a.Units = fakeUnits{st: UnitState{ActiveState: "failed", MainPID: runnerPID, ControlGroup: runnerCG}}
		},
		// An unreadable unit is never read as "no unit to compare".
		"unit unreadable": func(a *Admission, _ *Peer) { a.Units = fakeUnits{err: errors.New("bus closed")} },
		"peer exited":     func(a *Admission, _ *Peer) { a.Proc = &fakeProc{cgroup: map[int]string{}} },
		"no pid":          func(_ *Admission, p *Peer) { p.PID = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			a, p := goodAdmission(), Peer{PID: runnerPID, UID: 0}
			mutate(&a, &p)
			err := a.Admit(context.Background(), p)
			require.ErrorIs(t, err, ErrPeer)
		})
	}
}

func TestAdmitNamesAUserUnit(t *testing.T) {
	cg := "/user.slice/user-1000.slice/user@1000.service/runner.service"
	a := Admission{Unit: runnerUnit,
		Units: fakeUnits{st: UnitState{ActiveState: "active", MainPID: runnerPID, ControlGroup: cg}},
		Proc:  &fakeProc{starts: []string{"1"}, cgroup: map[int]string{runnerPID: cg}}}
	require.ErrorContains(t, a.Admit(context.Background(), Peer{PID: runnerPID}), "user-unit")
}

// A runner stopping gracefully still sends its last stage_end and job_end
// from its main process; that is what shutdown_timeout is sized for.
func TestAdmitTheRunnerWhileItsUnitStops(t *testing.T) {
	for _, state := range []string{"active", "reloading", "deactivating"} {
		a := goodAdmission()
		a.Units = fakeUnits{st: UnitState{ActiveState: state, MainPID: runnerPID, ControlGroup: runnerCG}}
		require.NoError(t, a.Admit(context.Background(), Peer{PID: runnerPID}), state)
	}
}
