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

// jade:ring local

package nodeshim

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/sbcheck"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const darwinLID = "0b6d2f1e-6a3c-4c1e-9a7b-2f0e8d4c5a11"

type darwinExec struct {
	path      string
	argv, env []string
	called    bool
}

// box is a directory holding a Mach-O agent and the shim's own image.
func box(t *testing.T, agent []byte) (dir string) {
	t.Helper()
	dir = testhome.OwnedDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "agent"), agent, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cilock"), machOBytes, 0o755))
	return dir
}

func shimIn(dir string, call *darwinExec) Shim {
	return Shim{
		Agent:      "agent1",
		Environ:    []string{"PATH=/usr/bin", "CILOCK_SESSION_KEY_FILE=/x", "CILOCK_NODE_SIGN_SOCKET=/tmp/attacker.sock", "CILOCK_COLLECTION_DIR=/tmp/c"},
		SelfExe:    filepath.Join(dir, "cilock"),
		Owners:     []int{os.Geteuid() + 7},
		SignSocket: nodeunit.DarwinSignSocket("agent1"),
		Exec: func(p string, argv, env []string) error {
			*call = darwinExec{p, argv, env, true}
			return nil
		},
	}
}

// resumeAgainst runs the resumed shim against a node that sends a spec for
// dir's agent, records hello, runs before, then answers verdict.
func resumeAgainst(t *testing.T, dir string, verdict nodectl.Verdict, before ...func()) (*nodectl.Hello, *darwinExec, error) {
	t.Helper()
	shimEnd, nodeEnd := net.Pipe()
	hello, call := &nodectl.Hello{}, &darwinExec{}
	done := make(chan error, 1)
	go func() {
		defer nodeEnd.Close()
		r := nodectl.NewReader(nodeEnd)
		spec := nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: darwinLID, Argv: []string{filepath.Join(dir, "agent"), "--flag"}}
		if err := nodectl.Write(nodeEnd, spec); err != nil {
			done <- err
			return
		}
		if err := nodectl.Read(r, hello); err != nil {
			done <- nil // the shim refused before hello
			return
		}
		for _, f := range before {
			f()
		}
		done <- nodectl.Write(nodeEnd, verdict)
	}()
	err := shimIn(dir, call).resume(shimEnd)
	_ = shimEnd.Close()
	require.NoError(t, <-done)
	return hello, call, err
}

func TestTheDarwinShimExecsTheMeasuredAgentByPathOnGo(t *testing.T) {
	trustAll(t)
	dir := box(t, machOBytes)
	hello, call, err := resumeAgainst(t, dir, nodectl.Verdict{Type: nodectl.TypeGo})
	require.NoError(t, err)
	require.True(t, call.called)
	require.Equal(t, filepath.Join(dir, "agent"), call.path)
	require.Equal(t, []string{filepath.Join(dir, "agent"), "--flag"}, call.argv)
	want := []string{"PATH=/usr/bin", LaunchIDEnv + "=" + darwinLID, nodeevidence.SignerSocketEnv + "=" + nodeunit.DarwinSignSocket("agent1")}
	require.ElementsMatch(t, want, call.env, "no stale key, no inherited sign socket, no collection directory")
	require.Equal(t, EnvNamesDigest(want), hello.EnvNamesSHA256)
	sum := sha256.Sum256(machOBytes)
	require.Equal(t, hex.EncodeToString(sum[:]), hello.AgentExeSHA256)
	require.Equal(t, hex.EncodeToString(sum[:]), hello.CilockExeSHA256)
	require.Equal(t, sbcheck.ReaderCDHash, hello.AgentCDHash, "the node holds the pid to this after go")
}

func TestTheDarwinShimExecsNothingOnRefuse(t *testing.T) {
	trustAll(t)
	_, call, err := resumeAgainst(t, box(t, machOBytes), nodectl.Verdict{Type: nodectl.TypeRefuse, Code: "boundary"})
	require.Error(t, err)
	require.False(t, call.called)
}

// The agent uid owns this directory and the file in it, as it would any
// path it can write: it could swap the file between measure and exec, so
// the real check refuses before anything is measured or sent.
func TestTheDarwinShimRefusesAnAgentTheAgentUIDCouldSwap(t *testing.T) {
	dir := box(t, machOBytes)
	_, call, err := resumeAgainst(t, dir, nodectl.Verdict{Type: nodectl.TypeGo})
	require.Error(t, err)
	require.False(t, call.called)
}

// A swap that lands anyway (only root could, under a trusted chain) after
// hello and before exec is caught by the last look, and nothing is exec'd.
func TestTheDarwinShimRefusesAnAgentSwappedAfterHello(t *testing.T) {
	trustAll(t)
	dir := box(t, machOBytes)
	swap := func() {
		other := filepath.Join(dir, "other")
		require.NoError(t, os.WriteFile(other, append(slices.Clone(machOBytes), 0xff), 0o755))
		require.NoError(t, os.Rename(other, filepath.Join(dir, "agent")))
	}
	_, call, err := resumeAgainst(t, dir, nodectl.Verdict{Type: nodectl.TypeGo}, swap)
	require.ErrorContains(t, err, "changed after it was measured")
	require.False(t, call.called)
}

// Enter keeps the node connection open across the exec into sandbox-exec
// under the published profile, and tells the resumed shim its number.
func TestTheDarwinShimEntersTheSandboxKeepingTheConnection(t *testing.T) {
	trustAll(t)
	sockDir, err := os.MkdirTemp("/tmp", "shim")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	ln, err := net.Listen("unix", filepath.Join(sockDir, "ctl.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			_, _ = c.Read(make([]byte, 1))
		}
	}()
	var call darwinExec
	var cloexec int
	s := shimIn(testhome.OwnedDir(t), &call)
	s.Dial = func() (net.Conn, error) { return net.Dial("unix", filepath.Join(sockDir, "ctl.sock")) }
	s.Exec = func(p string, argv, env []string) error {
		call = darwinExec{p, argv, env, true}
		fd, err := strconv.Atoi(argv[len(argv)-1])
		require.NoError(t, err)
		cloexec, err = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		require.NoError(t, err)
		return nil
	}
	require.NoError(t, s.Enter())
	require.Equal(t, SandboxExec, call.path)
	require.Equal(t, []string{SandboxExec, "-p", nodeunit.SeatbeltProfile, s.SelfExe, "node", "shim", "--instance", "agent1", "--resume-fd"}, call.argv[:len(call.argv)-1])
	require.Zero(t, cloexec&unix.FD_CLOEXEC, "the connection must survive the exec")
	require.Equal(t, s.Environ, call.env)
}

func TestTheDarwinShimRefusesANodeSocketPeerThatIsNotTheNode(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "shim")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "ctl.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	c, err := dialNode(sock, os.Geteuid(), 0)
	require.NoError(t, err, "the control: the peer is this uid")
	_ = c.Close()
	_, err = dialNode(sock, os.Geteuid()+1, 0)
	require.ErrorContains(t, err, "not the node")
}

// The node reads EOF as the exec, so the connection must still be open when
// the shim calls execve: the node, asked from inside Exec, sees no EOF yet.
func TestTheDarwinShimExecsWithTheNodeConnectionStillOpen(t *testing.T) {
	trustAll(t)
	dir := box(t, machOBytes)
	shimEnd, nodeEnd := net.Pipe()
	defer nodeEnd.Close()
	ask, open := make(chan struct{}), make(chan bool)
	go func() {
		r := nodectl.NewReader(nodeEnd)
		var hello nodectl.Hello
		spec := nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: darwinLID, Argv: []string{filepath.Join(dir, "agent")}}
		if nodectl.Write(nodeEnd, spec) != nil || nodectl.Read(r, &hello) != nil || nodectl.Write(nodeEnd, nodectl.Verdict{Type: nodectl.TypeGo}) != nil {
			close(open)
			return
		}
		<-ask
		_ = nodeEnd.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		var b [1]byte
		_, err := r.Read(b[:])
		open <- errors.Is(err, os.ErrDeadlineExceeded)
	}()
	call := &darwinExec{}
	s := shimIn(dir, call)
	var openAtExec bool
	s.Exec = func(string, []string, []string) error {
		ask <- struct{}{}
		openAtExec = <-open
		return nil
	}
	require.NoError(t, s.resume(shimEnd))
	require.True(t, openAtExec, "the node must not see EOF before execve")
}
