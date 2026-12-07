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

package cilockd

import (
	"net"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"golang.org/x/sys/unix"
)

const ownerPeerSource = mcptools.VerifiedBySoPeer

// peerCredOf is the kernel's answer for the far end of c: SO_PEERCRED (uid and
// pid of the process that connected, fixed at connect) and SO_COOKIE, the
// socket's per-boot unique cookie. Needs no capability.
func peerCredOf(c *net.UnixConn) (ownerPeer, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return ownerPeer{}, err
	}
	var p ownerPeer
	var cerr error
	if err := rc.Control(func(fd uintptr) {
		var cred *unix.Ucred
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if cerr != nil {
			return
		}
		p.UID, p.PID = cred.Uid, cred.Pid
		if ck, err := unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE); err == nil {
			p.Cookie = ck
		}
	}); err != nil {
		return ownerPeer{}, err
	}
	return p, cerr
}
