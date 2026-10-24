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
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// peerCred is the kernel's answer for who connected to c: LOCAL_PEERPID for
// the pid (M4 measured it names the connecting process,
// cilockd-node-everywhere.md section 8.1) and LOCAL_PEERCRED for its euid and
// primary gid. Both are recorded at connect, so the two reads name one
// process. A credential with no group is refused rather than read as gid 0.
func peerCred(c *net.UnixConn) (PeerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var pid int
	var cred *unix.Xucred
	var perr, cerr error
	if err := raw.Control(func(fd uintptr) {
		pid, perr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)      // #nosec G115 -- a socket fd fits an int
		cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED) // #nosec G115 -- a socket fd fits an int
	}); err != nil {
		return PeerCred{}, err
	}
	if err := errors.Join(perr, cerr); err != nil {
		return PeerCred{}, err
	}
	if pid < 1 || cred.Ngroups < 1 {
		return PeerCred{}, errors.New("the kernel named no peer process or group")
	}
	return PeerCred{PID: pid, UID: int(cred.Uid), GID: int(cred.Groups[0])}, nil
}
