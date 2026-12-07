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

package cilockd

import (
	"math"
	"net"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"golang.org/x/sys/unix"
)

const ownerPeerSource = mcptools.VerifiedByLocalPeer

// peerCredOf is the kernel's answer for the far end of c: LOCAL_PEERCRED (the
// credentials of the process that connected, fixed at connect) and
// LOCAL_PEERPID. macOS has no socket cookie; the listener numbers connections.
func peerCredOf(c *net.UnixConn) (ownerPeer, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return ownerPeer{}, err
	}
	var p ownerPeer
	var cerr error
	if err := rc.Control(func(fd uintptr) {
		var x *unix.Xucred
		x, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if cerr != nil {
			return
		}
		p.UID = x.Uid
		if pid, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID); err == nil && pid > 0 && pid <= math.MaxInt32 {
			p.PID = int32(pid)
		}
	}); err != nil {
		return ownerPeer{}, err
	}
	return p, cerr
}
