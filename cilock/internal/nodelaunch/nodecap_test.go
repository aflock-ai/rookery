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

// jade:ring local

package nodelaunch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodeclient"
	"github.com/stretchr/testify/require"
)

// More concurrent clients than node.sock's configured cap: every one past it
// gets a node-busy refusal the client reports as retryable, never a reset or
// a broken pipe (the failure mode of a crashed node).
func TestNodeSocketAnswersOverTheCapWithRetryableBusy(t *testing.T) {
	const limit, extra = 2, 20
	dir, err := os.MkdirTemp("/tmp", "nl") // a unix socket path is capped near 104 bytes
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "node.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{MaxLaunchConns: limit}
	go func() { _ = s.Serve(ctx, ln) }()

	// Fill the cap with connections whose request has not arrived: each holds
	// its slot until serve's ten-second read deadline.
	for range limit {
		c, err := net.Dial("unix", path)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
	}
	var wg sync.WaitGroup
	errs := make(chan error, extra)
	for range extra {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := nodeclient.Launch(ctx, nodeclient.Options{SocketPath: path, NodeUID: os.Getuid(),
				Profile: nodeclient.ProfileSystemd, User: "agent1", Argv: []string{"/usr/bin/true"}, ResultTimeout: 5 * time.Second}, &bytes.Buffer{})
			errs <- err
		}()
	}
	within(t, eventWait, func() struct{} { wg.Wait(); return struct{}{} })
	close(errs)
	for err := range errs {
		var re *nodeclient.RefusalError
		require.True(t, errors.As(err, &re), "want a node-busy refusal, got %v", err)
		require.Equal(t, CodeNodeBusy, re.Code)
		require.True(t, re.Retryable())
		require.Contains(t, re.Message, "2 launches")
	}
}

func TestDefaultLaunchCapFitsAFullNode(t *testing.T) {
	require.Equal(t, 256, (&Server{}).maxLaunchConns())
	require.Equal(t, 300, (&Server{MaxLaunchConns: 300}).maxLaunchConns())
}

// A --wait launch gives its slot back once the result is written: waiting for
// the agent to end must not count against the cap.
func TestWaitReleasesItsSlotOnceTheResultIsWritten(t *testing.T) {
	s, units, _, _ := newServer(t)
	srv, cli := net.Pipe()
	t.Cleanup(func() { _ = cli.Close() })
	released, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = srv.Close() }()
		s.serve(context.Background(), srv, PeerCred{}, func() { close(released) })
	}()
	req := request()
	req.Wait = true
	require.NoError(t, json.NewEncoder(cli).Encode(req))
	r := bufio.NewReader(cli)
	line := within(t, eventWait, func() []byte { b, _ := r.ReadBytes('\n'); return b })
	var res Result
	require.NoError(t, json.Unmarshal(line, &res))
	require.Nil(t, res.Refusal)
	within(t, eventWait, func() struct{} { <-released; return struct{}{} })
	select {
	case <-done:
		t.Fatal("serve returned before the launch ended")
	default:
	}
	units.then(ended("inactive", invocation1, 1, 0))
	within(t, eventWait, func() struct{} { _, _ = r.ReadBytes('\n'); <-done; return struct{}{} })
}
