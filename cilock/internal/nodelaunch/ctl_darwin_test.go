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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/sbcheck"
	"github.com/stretchr/testify/require"
)

// selfCDHash is this test binary's cdhash, which csops reports for this
// process: the tests' shim image and, unless a test says otherwise, the
// agent image the pid is held to after go.
var selfCDHash = sync.OnceValue(func() string {
	self, err := os.Executable()
	if err != nil {
		panic(err)
	}
	h, err := imageCDHash(self)
	if err != nil {
		panic(err)
	}
	return h
})

func darwinHello() nodectl.Hello {
	d := strings.Repeat("ab", 32)
	return nodectl.Hello{Type: nodectl.TypeHello, AgentExeSHA256: d, CilockExeSHA256: d, EnvNamesSHA256: d, AgentCDHash: selfCDHash()}
}

// darwinShim connects to sock from this process and plays the shim:
// read spec, send hello, read verdict, then close, which is what the node
// sees of an exec that kept this process's image.
func darwinShim(sock string) <-chan nodectl.Verdict { return darwinShimWith(sock, darwinHello(), nil) }

// darwinShimWith sends hello and, after a verdict, runs after on the
// connection before closing it. No verdict closes the channel empty.
func darwinShimWith(sock string, hello nodectl.Hello, after func(net.Conn)) <-chan nodectl.Verdict {
	verdicts := make(chan nodectl.Verdict, 1)
	go func() {
		defer close(verdicts)
		var c net.Conn
		var err error
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if c, err = net.Dial("unix", sock); err == nil || time.Now().After(deadline) {
				break
			}
		}
		if err != nil {
			return
		}
		defer c.Close()
		r := nodectl.NewReader(c)
		var s nodectl.Spec
		var v nodectl.Verdict
		if nodectl.Read(r, &s) == nil && nodectl.Write(c, hello) == nil && nodectl.Read(r, &v) == nil {
			verdicts <- v
			if after != nil {
				after(c)
			}
		}
	}()
	return verdicts
}

// darwinCtl is a handshake whose box job is this test's parent process: the
// shim connects from this process, so the kernel names this pid as the peer
// and its parent as the job's pid, as the observer spawns the shim.
func darwinCtl(t *testing.T) (CtlHandshake, Launch, *fakeLaunchctl, *[]Launch) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "nl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	job := os.Getppid()
	f := &fakeLaunchctl{prints: []string{jobPrint(box1, "running", job, 4, "agent1")}}
	seen := &[]Launch{}
	self, err := os.Executable()
	require.NoError(t, err)
	h := CtlHandshake{SocketPath: func(string) string { return filepath.Join(dir, "ctl.sock") }, Units: newLaunchd(f), ShimPath: self,
		OnHello: func(_ context.Context, l Launch, _ nodectl.Hello) error {
			*seen = append(*seen, l)
			*l.receipt = issued{gitoid: "gitoid:sha256:fixture"}
			return nil
		}, Timeout: 10 * time.Second}
	l := Launch{ID: "launch-1", User: "agent1", UID: os.Geteuid(), MainPID: uint32(job), InvocationID: box1 + "#4", // #nosec G115 -- a pid fits
		Argv: []string{"/usr/bin/true"}, receipt: new(issued)}
	return h, l, f, seen
}

// The control peer is the agent's pid, a child of the job's process (the
// observer), as the agent uid, and the job is still that run: the receipt is
// built on that pid, which is never the job's own.
func TestDarwinCtlNamesTheAgentPidUnderTheJob(t *testing.T) {
	h, l, _, seen := darwinCtl(t)
	verdicts := darwinShim(h.SocketPath(l.User))
	require.NoError(t, h.Run(context.Background(), l))
	require.Equal(t, nodectl.Verdict{Type: nodectl.TypeGo}, <-verdicts)
	require.Len(t, *seen, 1)
	require.Equal(t, os.Getpid(), (*seen)[0].AgentPID)
}

func TestDarwinCtlRefusesAPeerItCannotPlaceInTheBox(t *testing.T) {
	for name, tc := range map[string]struct {
		launch func(*Launch)
		job    string // the job as re-read after the peer checks
	}{
		"the job's own pid":         {launch: func(l *Launch) { l.MainPID = uint32(os.Getpid()) }}, // #nosec G115 -- a pid fits
		"a peer not under the job":  {launch: func(l *Launch) { l.MainPID = 1 }},
		"another uid":               {launch: func(l *Launch) { l.UID++ }},
		"the job ended":             {job: jobPrint(box1, "not running", 0, 4, "agent1")},
		"another run of the job":    {job: jobPrint(box1, "running", os.Getppid(), 5, "agent1")},
		"another pid for the job":   {job: jobPrint(box1, "running", os.Getppid()+1, 4, "agent1")},
		"a job read that fails now": {job: "garbage"},
	} {
		h, l, f, seen := darwinCtl(t)
		if tc.launch != nil {
			tc.launch(&l)
		}
		if tc.job != "" {
			f.prints = []string{tc.job}
		}
		if name == "the job's own pid" || name == "a peer not under the job" {
			f.prints = []string{jobPrint(box1, "running", int(l.MainPID), 4, "agent1")}
		}
		verdicts := darwinShim(h.SocketPath(l.User))
		require.Error(t, h.Run(context.Background(), l), name)
		_, ok := <-verdicts
		require.False(t, ok, "%s: no spec, so no verdict", name)
		require.Empty(t, *seen, name)
	}

	h, l, _, _ := darwinCtl(t)
	h.Units = nil
	_ = darwinShim(h.SocketPath(l.User))
	require.Error(t, h.Run(context.Background(), l), "no unit manager to re-read the job with")
}

// The hello must come from the shim's image (csops on the agent pid) and
// must name the agent by cdhash: either failing refuses before any receipt.
func TestDarwinCtlRefusesAHelloItCannotHoldToAnImage(t *testing.T) {
	reader := filepath.Join(t.TempDir(), "other")
	require.NoError(t, os.WriteFile(reader, sbcheck.Reader, 0o600))
	for name, tc := range map[string]struct {
		hello func(*nodectl.Hello)
		shim  string
	}{
		"an unsigned agent":                 {hello: func(h *nodectl.Hello) { h.AgentCDHash = "" }},
		"a peer not running the shim image": {shim: reader},
		"a shim image that cannot be read":  {shim: filepath.Join(t.TempDir(), "missing")},
	} {
		h, l, _, seen := darwinCtl(t)
		hello := darwinHello()
		if tc.hello != nil {
			tc.hello(&hello)
		}
		if tc.shim != "" {
			h.ShimPath = tc.shim
		}
		verdicts := darwinShimWith(h.SocketPath(l.User), hello, nil)
		require.Error(t, h.Run(context.Background(), l), name)
		require.Equal(t, nodectl.Verdict{Type: nodectl.TypeRefuse, Code: "hello"}, <-verdicts, name)
		require.Empty(t, *seen, "%s: no receipt", name)
	}
}

// After go the node waits for the exec (EOF on the close-on-exec ctl
// connection) and holds the pid to job.agent_cdhash. Another image, or a
// shim that writes instead of exec'ing, is a violation, which Handle turns
// into a killed box (CodeAgentImage).
func TestDarwinCtlHoldsTheAgentPidToItsCDHashAfterGo(t *testing.T) {
	h, l, _, _ := darwinCtl(t)
	verdicts := darwinShim(h.SocketPath(l.User))
	require.NoError(t, h.Run(context.Background(), l), "this pid still runs the image the hello named")
	require.Equal(t, nodectl.Verdict{Type: nodectl.TypeGo}, <-verdicts)

	for name, tc := range map[string]struct {
		cdhash string
		after  func(net.Conn)
		got    string
	}{
		"the pid runs another image": {cdhash: sbcheck.ReaderCDHash, got: selfCDHash()},
		"the shim wrote after go":    {after: func(c net.Conn) { _, _ = c.Write([]byte("x")) }},
	} {
		h, l, _, seen := darwinCtl(t)
		hello := darwinHello()
		if tc.cdhash != "" {
			hello.AgentCDHash = tc.cdhash
		}
		verdicts := darwinShimWith(h.SocketPath(l.User), hello, tc.after)
		err := h.Run(context.Background(), l)
		require.ErrorIs(t, err, ErrAgentImage, name)
		var v *ImageViolation
		require.ErrorAs(t, err, &v)
		require.Equal(t, ImageViolation{LaunchID: l.ID, PID: os.Getpid(), Want: hello.AgentCDHash, Got: tc.got, Reason: v.Reason}, *v, name)
		require.Equal(t, nodectl.Verdict{Type: nodectl.TypeGo}, <-verdicts, "%s: go was already sent", name)
		require.Len(t, *seen, 1, name)
	}
}

// held passes only while the shim is connected and silent: a shim that
// died (its pid could now be another process) or wrote fails before go.
func TestDarwinCtlHeldNeedsTheShimConnectedAndSilent(t *testing.T) {
	shim, node := unixPair(t)
	require.NoError(t, CtlHandshake{}.held(nodectl.NewReader(node), node))

	_, err := shim.Write([]byte("x"))
	require.NoError(t, err)
	require.Error(t, CtlHandshake{}.held(nodectl.NewReader(node), node), "bytes waiting")
	r := nodectl.NewReader(node)
	_, err = r.Peek(1)
	require.NoError(t, err)
	require.Error(t, CtlHandshake{}.held(r, node), "bytes already buffered")

	shim, node = unixPair(t)
	require.NoError(t, shim.Close())
	require.Error(t, CtlHandshake{}.held(nodectl.NewReader(node), node), "the shim is gone")
}
