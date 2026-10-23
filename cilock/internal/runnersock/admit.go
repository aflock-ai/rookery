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

// Package runnersock is cilockd's runner socket, /run/cilockd/runner.sock: a
// node role (alps2-contract.md A1) that a CI runner's main process reports
// each job to (cilockd-slsa-build-l3.md section 5). The decisions this
// package implements are in docs/design/planned/cilockd-runner-protocol-p3-p4.md.
package runnersock

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Peer is the kernel's SO_PEERCRED answer for a connection.
type Peer struct{ PID, UID int }

// UnitState is what systemd reports about the enrolled runner unit, read
// as one invocation (the reader brackets its reads with InvocationID).
type UnitState struct {
	ActiveState  string
	MainPID      int
	ControlGroup string
}

// Units reads the enrolled unit's state over D-Bus.
type Units interface {
	State(ctx context.Context, unit string) (UnitState, error)
}

// Proc reads the two /proc facts admission compares for a pid.
type Proc interface {
	// StartTime is field 22 of /proc/<pid>/stat; a pid recycled between two
	// reads changes it.
	StartTime(pid int) (string, error)
	// Cgroup is the path of the one 0:: line of /proc/<pid>/cgroup.
	Cgroup(pid int) (string, error)
}

// Admitter decides whether a connection may send a request.
type Admitter interface {
	Admit(ctx context.Context, p Peer) error
}

// Admission decides whether a connection is the enrolled runner unit's main
// process (section 5.2, design note D8). It reads nothing the peer sent.
type Admission struct {
	Unit  string
	Units Units
	Proc  Proc
}

// ErrPeer is wrapped by every admission refusal; the server answers it with
// runner-peer.
var ErrPeer = errors.New("runner-peer")

// systemSlice is where a system unit's cgroup lives. A user unit's process
// can move itself within its delegated subtree and restart its own manager,
// so neither its cgroup nor its MainPID names something the user does not
// control (section 5.2, "System units only").
const systemSlice = "/system.slice/"

// runningStates are the unit states in which its main process is the
// runner itself. deactivating is one: a graceful stop (SIGTERM, then up to
// shutdown_timeout) is exactly when the runner sends its last stage_end and
// job_end, and the node rules size shutdown_timeout for that (§6.3).
// Measured on the e2e VM: refusing it lost the job_end of a stopped runner.
var runningStates = map[string]bool{"active": true, "reloading": true, "deactivating": true}

func refusePeer(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrPeer, fmt.Sprintf(format, a...))
}

// Admit runs the checks of section 5.2 in order: uid 0; the peer's start
// time, then the unit's MainPID and ControlGroup, then the peer's cgroup,
// then the start time again, so a pid that exited and was reused between
// the reads is refused rather than judged as the new process.
func (a Admission) Admit(ctx context.Context, p Peer) error {
	if p.UID != 0 {
		return refusePeer("peer uid %d is not 0", p.UID)
	}
	if p.PID <= 0 {
		return refusePeer("peer has no pid")
	}
	before, err := a.Proc.StartTime(p.PID)
	if err != nil {
		return refusePeer("peer pid %d: %v", p.PID, err)
	}
	st, err := a.Units.State(ctx, a.Unit)
	if err != nil {
		return refusePeer("unit %s could not be read: %v", a.Unit, err)
	}
	switch {
	case !runningStates[st.ActiveState]:
		return refusePeer("unit %s is %s", a.Unit, st.ActiveState)
	case !strings.HasPrefix(st.ControlGroup, systemSlice):
		return refusePeer("user-unit: unit %s is in cgroup %q, not under %s", a.Unit, st.ControlGroup, systemSlice)
	case st.MainPID != p.PID:
		return refusePeer("peer pid %d is not unit %s's main pid %d", p.PID, a.Unit, st.MainPID)
	}
	cg, err := a.Proc.Cgroup(p.PID)
	if err != nil {
		return refusePeer("peer pid %d: %v", p.PID, err)
	}
	if cg != st.ControlGroup {
		return refusePeer("peer pid %d is in cgroup %q, not unit %s's %q", p.PID, cg, a.Unit, st.ControlGroup)
	}
	after, err := a.Proc.StartTime(p.PID)
	if err != nil || after != before {
		return refusePeer("peer pid %d was replaced while it was read", p.PID)
	}
	return nil
}
