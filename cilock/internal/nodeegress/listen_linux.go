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

package nodeegress

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// SystemdListener takes the one listening socket systemd passed (sd_listen_fds
// semantics: LISTEN_PID names this process and LISTEN_FDS is exactly 1, the
// descriptor at fd) and returns it with its sockfs inode, which the node
// matches against the one socket row in the agent's namespace (design §4.2).
// It refuses anything else rather than guess: a listener on the wrong address
// is not the one PID 1 bound for this profile.
func SystemdListener(getenv func(string) string, pid int, fd uintptr, wantAddr string) (*net.TCPListener, uint64, error) {
	if getenv("LISTEN_PID") != strconv.Itoa(pid) || getenv("LISTEN_FDS") != "1" {
		return nil, 0, fmt.Errorf("want exactly one socket from systemd for pid %d (LISTEN_PID=%q LISTEN_FDS=%q)",
			pid, getenv("LISTEN_PID"), getenv("LISTEN_FDS"))
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(fd), &st); err != nil { // #nosec G115 -- a descriptor fits an int
		return nil, 0, fmt.Errorf("listener fd %d: %w", fd, err)
	}
	f := os.NewFile(fd, "systemd-listener")
	defer func() { _ = f.Close() }() // FileListener holds its own dup
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, 0, fmt.Errorf("listener fd %d: %w", fd, err)
	}
	tl, ok := ln.(*net.TCPListener)
	if !ok || tl.Addr().String() != wantAddr {
		_ = ln.Close()
		return nil, 0, fmt.Errorf("listener fd %d is %s, want TCP %s", fd, ln.Addr(), wantAddr)
	}
	return tl, st.Ino, nil
}

// PeerUID is the kernel's SO_PEERCRED uid for a unix socket's other end.
func PeerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) // #nosec G115 -- a descriptor fits an int
	}); err != nil {
		return -1, err
	}
	if serr != nil {
		return -1, serr
	}
	return int(cred.Uid), nil
}
