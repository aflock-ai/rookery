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

//go:build linux

package nodeegress

import (
	"net"
	"os"
	"strconv"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// listenerFD hands back a dup of a fresh loopback listener's descriptor, as
// systemd would pass it, and that socket's inode.
func listenerFD(t *testing.T) (uintptr, uint64, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	f, err := ln.(*net.TCPListener).File()
	require.NoError(t, err)
	defer f.Close()
	fd, err := unix.Dup(int(f.Fd())) // a bare descriptor no *os.File owns, as systemd's fd 3 is
	require.NoError(t, err)
	var st unix.Stat_t
	require.NoError(t, unix.Fstat(fd, &st))
	return uintptr(fd), st.Ino, ln.Addr().String()
}

func TestSystemdListenerTakesExactlyTheOneSocket(t *testing.T) {
	pid := os.Getpid()
	env := func(p, n string) func(string) string {
		return func(k string) string {
			return map[string]string{"LISTEN_PID": p, "LISTEN_FDS": n}[k]
		}
	}
	fd, ino, addr := listenerFD(t)
	ln, got, err := SystemdListener(env(strconv.Itoa(pid), "1"), pid, fd, addr)
	require.NoError(t, err)
	defer ln.Close()
	require.Equal(t, ino, got, "the inode is the passed socket's, which the node matches in the agent's namespace")

	for name, getenv := range map[string]func(string) string{
		"no systemd":        env("", ""),
		"another process's": env(strconv.Itoa(pid+1), "1"),
		"two sockets":       env(strconv.Itoa(pid), "2"),
	} {
		fd, _, addr := listenerFD(t)
		_, _, err := SystemdListener(getenv, pid, fd, addr)
		require.Error(t, err, name)
	}
	fd, _, _ = listenerFD(t)
	_, _, err = SystemdListener(env(strconv.Itoa(pid), "1"), pid, fd, "127.0.0.1:3128")
	require.Error(t, err, "a listener on another address is not the one PID 1 bound")
}

func TestPeerUIDIsTheKernelsAnswer(t *testing.T) {
	path := testhome.SocketPath(t, "s")
	ln, err := net.Listen("unix", path)
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		c, err := net.Dial("unix", path)
		if err == nil {
			defer c.Close()
			_, _ = c.Read(make([]byte, 1))
		}
	}()
	c, err := ln.Accept()
	require.NoError(t, err)
	defer c.Close()
	uid, err := PeerUID(c)
	require.NoError(t, err)
	require.Equal(t, os.Getuid(), uid)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_, err = PeerUID(a)
	require.Error(t, err, "only a unix socket has a peer credential")
}
