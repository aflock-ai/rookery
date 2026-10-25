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
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// checkPeer is section 3: the kernel's uid, the cgroup bracketed by the
// process start time (a pid recycled between the reads changes it), then
// the unit still on the invocation the receipt was issued for. Nothing the
// peer sent is read first.
func (d *SignerDoor) checkPeer(ctx context.Context, units unitManager, l Launch, c *net.UnixConn) (string, error) {
	peer, err := peerCred(c)
	if err != nil {
		return nodeevidence.RefuseSignerPeer, errors.New("the peer's credentials could not be read")
	}
	if peer.UID != l.UID {
		return nodeevidence.RefuseSignerPeer, fmt.Errorf("peer uid %d is not the launch's uid %d", peer.UID, l.UID)
	}
	proc := d.Proc.orHost()
	before, err1 := proc.StartTime(peer.PID)
	cg, err2 := proc.Cgroup(peer.PID)
	after, err3 := proc.StartTime(peer.PID)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nodeevidence.RefuseSignerPeer, fmt.Errorf("peer pid %d: %w", peer.PID, err)
	}
	if before != after {
		return nodeevidence.RefuseSignerPeer, fmt.Errorf("peer pid %d was replaced while it was read", peer.PID)
	}
	if cg != l.ControlGroup {
		return nodeevidence.RefuseSignerPeer, fmt.Errorf("peer pid %d is in cgroup %q, not the launch's %q", peer.PID, cg, l.ControlGroup)
	}
	st, err := units.State(ctx, l.User)
	if err != nil || st.ActiveState != stateActive || st.InvocationID != l.InvocationID {
		return nodeevidence.RefuseSignerLaunchEnded, errors.New("the launch's invocation is no longer running")
	}
	return "", nil
}

func (p Proc) orHost() Proc {
	if p.StartTime == nil {
		p.StartTime = procStartTime
	}
	if p.Cgroup == nil {
		p.Cgroup = procCgroup
	}
	return p
}

// procStartTime is field 22 of /proc/<pid>/stat, counted after the last ')'
// so a command name holding spaces or parentheses cannot shift it.
func procStartTime(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return "", errors.New("stat has no command name")
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 20 { // field 3 is fields[0], so 22 is fields[19]
		return "", errors.New("stat is too short")
	}
	return fields[19], nil
}

// procCgroup is the path of a unified-hierarchy process: exactly one line, 0::<path>.
func procCgroup(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "0::") {
		return "", errors.New("not a single cgroup v2 line")
	}
	return strings.TrimPrefix(lines[0], "0::"), nil
}
