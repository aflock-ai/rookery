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

// Until the darwin backend lands (macos-es-observer.md section 13.2, 5d-3b
// and 5d-3c), a darwin node names no requester, serves no sign.sock peer and
// issues no receipt: each refuses rather than read a Linux source.
func TestDarwinBackendRefusesUntilItLands(t *testing.T) {
	_, server := unixPair(t)

	_, err := peerCred(server)
	require.ErrorIs(t, err, errNoDarwinBackend)

	code, err := (&SignerDoor{}).checkPeer(context.Background(), nil, Launch{UID: 501}, server)
	require.ErrorIs(t, err, errNoDarwinBackend)
	require.Equal(t, nodeevidence.RefuseSignerPeer, code)

	_, err = (&Receipts{}).readBack(Launch{}, nodectl.Hello{}, nil)
	require.ErrorIs(t, err, errNoDarwinBackend)
}

// A launch on darwin is refused at the first backend call, before a
// handshake or a receipt: the requester cannot be named.
func TestDarwinServeRefusesTheRequester(t *testing.T) {
	client, server := unixPair(t)
	done := make(chan struct{})
	go func() { defer close(done); (&Server{}).serveConn(context.Background(), server) }()
	_, _ = client.Write([]byte(`{"type":"launch.request","user":"agent","argv":["x"]}` + "\n"))
	buf := make([]byte, 1)
	n, _ := client.Read(buf)
	<-done
	require.Zero(t, n, "a connection whose peer cannot be named gets no answer")
}
