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
	"context"
	"errors"
	"fmt"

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

// proc is what the kernel reports of a process: its parent and its real,
// effective and saved uids.
type proc struct{ ppid, ruid, euid, svuid int }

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
	return proc{ppid: int(e.Ppid), ruid: int(e.Pcred.P_ruid), euid: int(e.Ucred.Uid), svuid: int(e.Pcred.P_svuid)}, nil
}
