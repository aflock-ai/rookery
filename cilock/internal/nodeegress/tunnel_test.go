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

package nodeegress

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// tcpPair returns the two ends of one loopback TCP connection; net.Pipe has
// no half-close, which is the behaviour under test.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	b, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = a.Close(), b.Close() })
	return a, b
}

// startTunnel wires agent <-> [proxy side | tunnel | upstream side] <-> server
// and returns the agent end, the server end and a channel closed when run
// returns.
func startTunnel(t *testing.T, first string, idle time.Duration) (*tunnel, net.Conn, net.Conn, chan struct{}) {
	agent, client := tcpPair(t)
	up, server := tcpPair(t)
	tu := newLedger([]nodeevidence.Endpoint{{Host: allowedHost, Port: 443}}, 1).open(0, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tu.run(client, client, up, []byte(first), idle)
		_, _ = client.Close(), up.Close()
	}()
	return tu, agent, server, done
}

func ended(t *testing.T, done chan struct{}, within time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatal("tunnel still running")
	}
}

func TestTunnelKeepsAHalfClosedSideReading(t *testing.T) {
	tu, agent, server, done := startTunnel(t, "hello", time.Minute)
	_, err := io.WriteString(agent, "+more")
	require.NoError(t, err)
	require.NoError(t, agent.(*net.TCPConn).CloseWrite())
	got, err := io.ReadAll(server) // EOF arrives only if the tunnel half-closed upstream
	require.NoError(t, err)
	require.Equal(t, "hello+more", string(got))
	_, err = io.WriteString(server, "pong")
	require.NoError(t, err)
	require.NoError(t, server.Close())
	got, err = io.ReadAll(agent)
	require.NoError(t, err)
	require.Equal(t, "pong", string(got))
	ended(t, done, 5*time.Second)
	require.Equal(t, [2]int64{10, 4}, [2]int64{tu.up.Load(), tu.down.Load()})
}

// slowConn's Write succeeds after a delay, like a peer that drains late.
type slowConn struct {
	net.Conn
	delay time.Duration
}

func (s slowConn) SetWriteDeadline(time.Time) error { return nil }
func (s slowConn) Write(b []byte) (int, error)      { time.Sleep(s.delay); return len(b), nil }

// A write that completes is activity: the other direction's idle check must
// measure from when the bytes left, not from when they were read.
func TestTunnelWriteCountsAsActivity(t *testing.T) {
	tu := newLedger([]nodeevidence.Endpoint{{Host: allowedHost, Port: 443}}, 1).open(0, nil)
	start := time.Now()
	require.NoError(t, tu.write(slowConn{delay: 50 * time.Millisecond}, []byte("x"), &tu.up, time.Second))
	require.GreaterOrEqual(t, tu.last.Load(), start.Add(50*time.Millisecond).UnixNano())
	require.Equal(t, int64(1), tu.up.Load())
}

func TestTunnelClosesWhenQuietBothWaysOnly(t *testing.T) {
	const idle = 200 * time.Millisecond
	// The server streams for three idle periods while the agent sends
	// nothing: the agent side's read deadline fires, but the tunnel is busy.
	_, agent, server, done := startTunnel(t, "x", idle)
	go func() {
		for range 9 {
			_, _ = io.WriteString(server, "tick")
			time.Sleep(idle / 3)
		}
	}()
	buf := make([]byte, 36)
	_, err := io.ReadFull(agent, buf)
	require.NoError(t, err, "a one-way stream must outlive the idle timeout")
	// Now both ways are quiet: the tunnel closes on its own.
	ended(t, done, 3*time.Second)
	_ = agent.SetReadDeadline(time.Now().Add(time.Second))
	_, err = io.ReadAll(agent)
	require.NoError(t, err, "the agent sees EOF, not its own deadline")
}
