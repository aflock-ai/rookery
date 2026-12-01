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

package nodeshim

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/safefs"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

const lid = "0b6d2f1e-6a3c-4c1e-9a7b-2f0e8d4c5a11"

type execCall struct {
	content   []byte
	argv, env []string
	called    bool
}

// harness wires a shim to an in-memory node that sends spec, records the
// hello, runs beforeVerdict, and answers with verdict, or hangs up without
// one when verdict is nil. Exec returns execErr.
func harness(t *testing.T, execErr error, spec, verdict any, beforeVerdict ...func()) (Shim, *nodectl.Hello, *execCall, chan error) {
	t.Helper()
	dir := testhome.OwnedDir(t)
	shimEnd, nodeEnd := net.Pipe()
	hello, call := &nodectl.Hello{}, &execCall{}
	done := make(chan error, 1)
	go func() {
		defer nodeEnd.Close()
		r := nodectl.NewReader(nodeEnd)
		if err := nodectl.Write(nodeEnd, spec); err != nil {
			done <- err
			return
		}
		if err := nodectl.Read(r, hello); err != nil {
			done <- err
			return
		}
		for _, f := range beforeVerdict {
			f()
		}
		if verdict == nil {
			done <- nil // the deferred Close hangs up before any verdict
			return
		}
		done <- nodectl.Write(nodeEnd, verdict)
	}()
	self, err := os.Executable()
	require.NoError(t, err)
	s := Shim{
		Dial: func() (net.Conn, error) { return shimEnd, nil },
		// A retired G1 shim's variable, inherited: it must not reach the agent.
		// So is a sign socket the agent did not get from this shim.
		Environ:       []string{"PATH=/usr/bin", "CILOCK_SESSION_KEY_FILE=/home/attacker/key", "CILOCK_NODE_SIGN_SOCKET=/tmp/attacker.sock", "LANG=C"},
		SignSocket:    "/run/cilock-launch/agent1/sign.sock",
		SelfExe:       self,
		UID:           uint32(os.Getuid()), // #nosec G115 -- a uid fits
		Workspace:     dir,
		OpenWorkspace: func() (safefs.Dir, error) { return safefs.OpenDir(dir) },
		Exec: func(exe *os.File, argv, env []string) error {
			b, err := io.ReadAll(io.NewSectionReader(exe, 0, 1<<30))
			require.NoError(t, err)
			*call = execCall{content: b, argv: argv, env: env, called: true}
			return execErr
		},
	}
	return s, hello, call, done
}

func goSpec(agent string) nodectl.Spec {
	return nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: lid, Argv: []string{agent}}
}

var goVerdict = nodectl.Verdict{Type: nodectl.TypeGo}

func fileSum(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	return sum(b)
}

// requireNothingLeft asserts a failed launch left no collection directory.
func requireNothingLeft(t *testing.T, s Shim, name string) {
	t.Helper()
	_, err := os.Lstat(filepath.Join(s.Workspace, ".cilock", "launches", lid))
	require.ErrorIs(t, err, os.ErrNotExist, "%s: no collection directory is left", name)
}

func TestShimExecsTheMeasuredFileOnlyAfterGo(t *testing.T) {
	agent, agentSum := agentFile(t)
	argv := []string{agent, "-p", "hi"}
	s, hello, call, done := harness(t, nil, nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: lid, Argv: argv}, goVerdict)
	require.NoError(t, s.Run())
	require.NoError(t, <-done)

	require.NoError(t, hello.Validate())
	require.Equal(t, agentSum, hello.AgentExeSHA256)
	require.Equal(t, fileSum(t, s.SelfExe), hello.CilockExeSHA256)
	collection := filepath.Join(s.Workspace, ".cilock", "launches", lid)
	wantEnv := []string{"PATH=/usr/bin", "LANG=C", LaunchIDEnv + "=" + lid, CollectionDirEnv + "=" + collection,
		"CILOCK_NODE_SIGN_SOCKET=/run/cilock-launch/agent1/sign.sock"}
	fi, err := os.Lstat(collection)
	require.NoError(t, err)
	require.Equal(t, os.ModeDir|0o700, fi.Mode(), "the collection directory is owner-only")
	require.Equal(t, EnvNamesDigest(wantEnv), hello.EnvNamesSHA256)

	require.True(t, call.called)
	require.Equal(t, argv, call.argv)
	require.Equal(t, wantEnv, call.env, "no session key variable reaches the agent, and the sign socket is the shim's own")
	require.Equal(t, agentSum, sum(call.content), "the descriptor exec'd holds the bytes measured")
}

// The session key never enters the box (alps2-node-signer.md section 1): the
// shim writes no key file, the G1 path stays empty, the workspace gains only
// the collection tree, and the hello carries no key member.
func TestShimWritesNoSessionKey(t *testing.T) {
	agent, _ := agentFile(t)
	s, hello, call, done := harness(t, nil, goSpec(agent), goVerdict)
	require.NoError(t, s.Run())
	require.NoError(t, <-done)
	require.True(t, call.called)
	_, err := os.Lstat("/tmp/cilock-session.key")
	require.ErrorIs(t, err, os.ErrNotExist, "nothing at the G1 key path")
	entries, err := os.ReadDir(s.Workspace)
	require.NoError(t, err)
	require.Len(t, entries, 1, "the workspace gains only .cilock")
	raw, err := json.Marshal(hello)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "session")
}

func TestShimNeverExecsWithoutGo(t *testing.T) {
	agent, _ := agentFile(t)
	for name, verdict := range map[string]any{
		"refuse":          nodectl.Verdict{Type: nodectl.TypeRefuse, Code: "readback"},
		"refuse, no code": nodectl.Verdict{Type: nodectl.TypeRefuse},
		"go with a code":  nodectl.Verdict{Type: nodectl.TypeGo, Code: "x"},
		"other type":      nodectl.Verdict{Type: "goo"},
		"extra field":     map[string]string{"type": "go", "also": "x"},
	} {
		s, _, call, done := harness(t, nil, goSpec(agent), verdict)
		require.Error(t, s.Run(), name)
		require.NoError(t, <-done, name)
		require.False(t, call.called, name)
		requireNothingLeft(t, s, name)
	}
}

// A node that hangs up after hello, before any verdict: the shim removes the
// collection directory and never execs.
func TestShimUndoesTheLaunchWhenTheNodeHangsUpBeforeAVerdict(t *testing.T) {
	agent, _ := agentFile(t)
	s, _, call, done := harness(t, nil, goSpec(agent), nil)
	require.Error(t, s.Run())
	require.NoError(t, <-done)
	require.False(t, call.called)
	requireNothingLeft(t, s, "hang-up before a verdict")
}

// A failed exec undoes the launch the same way a refusal does.
func TestShimUndoesTheLaunchWhenExecFails(t *testing.T) {
	agent, _ := agentFile(t)
	s, _, call, done := harness(t, errors.New("ENOEXEC"), goSpec(agent), goVerdict)
	require.ErrorContains(t, s.Run(), "ENOEXEC")
	require.NoError(t, <-done)
	require.True(t, call.called)
	requireNothingLeft(t, s, "exec failure")
}

func TestShimRefusesASpecItWouldHaveToInterpret(t *testing.T) {
	agent, _ := agentFile(t)
	script := filepath.Join(testhome.OwnedDir(t), "script")
	require.NoError(t, os.WriteFile(script, []byte("#!/bin/sh\necho hi\n"), 0o700))
	for name, spec := range map[string]any{
		"relative":       nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: lid, Argv: []string{"agent"}},
		"unclean":        nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: lid, Argv: []string{filepath.Dir(agent) + "/../" + filepath.Base(filepath.Dir(agent)) + "/agent"}},
		"empty":          nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: lid},
		"no launch id":   nodectl.Spec{Type: nodectl.TypeSpec, Argv: []string{agent}},
		"path launch id": nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: "../../../etc", Argv: []string{agent}},
		"wrong type":     nodectl.Spec{Type: nodectl.TypeHello, Argv: []string{agent}},
		"script":         goSpec(script), // measure's own cases are in measure_test.go
		"extra field":    map[string]any{"type": "spec", "launch_id": lid, "argv": []string{agent}, "uid": 0},
	} {
		s, _, call, _ := harness(t, nil, spec, goVerdict)
		require.Error(t, s.Run(), name)
		require.False(t, call.called, name)
		requireNothingLeft(t, s, name)
	}
}

// A launch directory that already exists is someone else's: the shim
// neither uses nor removes it.
func TestShimRefusesAnExistingLaunchDirectory(t *testing.T) {
	agent, _ := agentFile(t)
	s, _, call, _ := harness(t, nil, goSpec(agent), goVerdict)
	planted := filepath.Join(s.Workspace, ".cilock", "launches", lid)
	require.NoError(t, os.MkdirAll(planted, 0o700))
	require.ErrorContains(t, s.Run(), "collection directory")
	require.False(t, call.called)
	require.DirExists(t, planted)
}

// The agent is re-checked after go and before exec: a rename aside and back
// while the node decides refuses the launch and undoes it.
func TestShimRefusesAnAgentChangedWhileTheNodeDecides(t *testing.T) {
	agent, _ := agentFile(t)
	change := func() {
		time.Sleep(20 * time.Millisecond)
		require.NoError(t, os.Rename(agent, agent+".aside"))
		require.NoError(t, os.Rename(agent+".aside", agent))
	}
	s, _, call, done := harness(t, nil, goSpec(agent), goVerdict, change)
	require.ErrorContains(t, s.Run(), "measured")
	require.NoError(t, <-done)
	require.False(t, call.called)
	requireNothingLeft(t, s, "changed after go")
}
