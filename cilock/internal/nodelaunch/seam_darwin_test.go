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

// jade:ring local

package nodelaunch

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/stretchr/testify/require"
)

// unixPair is a connected pair of unix stream sockets. The directory is
// short because a darwin socket path holds at most 103 bytes.
func unixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "nl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	server, err := ln.AcceptUnix()
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

// Until the rest of the darwin backend lands (macos-es-observer.md section
// 13.2, 5d-3b and 5d-3c), a darwin node serves no sign.sock peer and issues
// no receipt: each refuses rather than read a Linux source.
func TestDarwinBackendRefusesUntilItLands(t *testing.T) {
	_, server := unixPair(t)

	code, err := (&SignerDoor{}).checkPeer(context.Background(), nil, Launch{UID: 501}, server)
	require.ErrorIs(t, err, errNoDarwinBackend)
	require.Equal(t, nodeevidence.RefuseSignerPeer, code)

	_, err = (&Receipts{}).readBack(Launch{}, nodectl.Hello{}, nil)
	require.ErrorIs(t, err, errNoDarwinBackend)
}

// The requester is the kernel's: LOCAL_PEERPID for the pid, LOCAL_PEERCRED
// for the uid and primary gid of the process that connected.
func TestDarwinPeerCredIsTheConnectingProcess(t *testing.T) {
	_, server := unixPair(t)
	peer, err := peerCred(server)
	require.NoError(t, err)
	require.Equal(t, PeerCred{PID: os.Getpid(), UID: os.Geteuid(), GID: os.Getegid()}, peer)
}

// A connection that is not a unix socket's has no peer to read.
func TestDarwinPeerCredRefusesAClosedConn(t *testing.T) {
	_, server := unixPair(t)
	require.NoError(t, server.Close())
	_, err := peerCred(server)
	require.Error(t, err)
}
