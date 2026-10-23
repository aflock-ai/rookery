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

package runnersock

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type recordingAdmitter struct {
	err  error
	peer atomic.Pointer[Peer]
}

func (a *recordingAdmitter) Admit(_ context.Context, p Peer) error {
	a.peer.Store(&p)
	return a.err
}

func serveOnTemp(t *testing.T, adm Admitter) (string, *harness) {
	t.Helper()
	h := newHarness(t)
	path := testhome.SocketPath(t, "runner.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- (&Server{Admission: adm, Jobs: h.s}).Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return path, h
}

func call(t *testing.T, path, line string, fds ...int) map[string]any {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	var oob []byte
	if len(fds) > 0 {
		oob = unix.UnixRights(fds...)
	}
	_, _, err = c.WriteMsgUnix([]byte(line+"\n"), oob, nil)
	require.NoError(t, err)
	ans, err := bufio.NewReader(c).ReadBytes('\n')
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(ans, &m))
	return m
}

// The kernel's credentials reach admission, and a refused peer gets
// runner-peer with no request read and no state changed.
func TestServeAdmitsBeforeReading(t *testing.T) {
	adm := &recordingAdmitter{err: errors.New("no")}
	path, h := serveOnTemp(t, adm)
	ans := call(t, path, h.v["gitlab/job_begin/artifactory"])
	require.Equal(t, ne.RefuseRunnerPeer, ans["code"])
	require.Equal(t, os.Getpid(), adm.peer.Load().PID)
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	require.Empty(t, h.s.jobs, "a refused peer changed no state")
}

func TestServeCarriesDescriptorsToJobEnd(t *testing.T) {
	path, h := serveOnTemp(t, &recordingAdmitter{})
	jb := call(t, path, h.v["gitlab/job_begin/artifactory"])
	handle, _ := jb["job_handle"].(string)
	require.Len(t, handle, 32)
	f1, err := os.CreateTemp(t.TempDir(), "a")
	require.NoError(t, err)
	f2, err := os.CreateTemp(t.TempDir(), "b")
	require.NoError(t, err)
	line := strings.ReplaceAll(h.v["gitlab/job_end/subjects-and-cache"], vectorHandle, handle)
	ans := call(t, path, line, int(f1.Fd()), int(f2.Fd()))
	require.Equal(t, "job_end_result", ans["type"], "%v", ans)
	require.Nil(t, ans["provenance"])
	// Sent without the descriptors, the same subjects are refused.
	jb = call(t, path, strings.Replace(h.v["gitlab/job_begin/artifactory"], `"id":"123"`, `"id":"124"`, 1))
	line = strings.ReplaceAll(h.v["gitlab/job_end/subjects-and-cache"], vectorHandle, jb["job_handle"].(string))
	require.Equal(t, ne.RefuseRunnerSubject, call(t, path, line)["code"])
}

func TestServeRefusesAnOversizeLine(t *testing.T) {
	path, _ := serveOnTemp(t, &recordingAdmitter{})
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	go func() { _, _ = c.Write([]byte(`{"pad":"` + strings.Repeat("a", ne.RunnerLineCap+16) + "\"}\n")) }()
	ans, err := bufio.NewReader(c).ReadBytes('\n')
	require.NoError(t, err)
	require.Contains(t, string(ans), ne.RefuseRunnerRequest)
}

// One request per connection: bytes after the first line are refused, not
// read as a second request.
func TestServeRefusesASecondLine(t *testing.T) {
	path, h := serveOnTemp(t, &recordingAdmitter{})
	two := h.v["gitlab/runner_hello/full"] + "\n" + h.v["gitlab/runner_hello/full"]
	require.Equal(t, ne.RefuseRunnerRequest, call(t, path, two)["code"])
}
