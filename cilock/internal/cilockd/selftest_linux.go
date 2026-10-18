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
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// osBuild names the kernel for the self-test-failed reply.
func osBuild() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "linux unknown"
	}
	return "linux " + unix.ByteSliceToString(u.Release[:])
}

// systemSelfCheck requires the lookup to name this process's own uid and the
// inode /proc/self/fd gives the dialing socket (§3.2; Linux gives no pid).
func systemSelfCheck(client, srv *net.TCPConn) error {
	l, err := newSockDiag(os.ReadFile)
	if err != nil {
		return err
	}
	want, err := socketInode(client)
	if err != nil {
		return err
	}
	kp, err := l.peer(srv)
	if err != nil {
		return err
	}
	if uid := os.Getuid(); int64(kp.UID) != int64(uid) || kp.Inode != want {
		return fmt.Errorf("lookup named uid %d inode %d for our own socket, uid %d inode %d", kp.UID, kp.Inode, uid, want)
	}
	return nil
}
