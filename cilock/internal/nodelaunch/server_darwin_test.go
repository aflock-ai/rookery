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
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

// handshakeSaw records the launch the handshake was handed.
type handshakeSaw struct{ got Launch }

func (h *handshakeSaw) Run(_ context.Context, l Launch) error { h.got = l; return nil }

// newDarwinServer is a Mac node over a box job read by fakeLaunchctl, with
// agent1's plist installed as enable-agent renders it for this node.
func newDarwinServer(t *testing.T, prints ...string) (*Server, *fakeLaunchctl, map[string][]byte) {
	t.Helper()
	plist, err := nodeunit.RenderBoxPlist("agent1", os.Geteuid())
	require.NoError(t, err)
	path, err := nodeunit.BoxPlistPath("agent1")
	require.NoError(t, err)
	files := map[string][]byte{path: []byte(plist)}
	f := &fakeLaunchctl{prints: prints}
	s := &Server{Units: newLaunchd(f), Handshake: &handshakeSaw{},
		ReadFile: func(p string) ([]byte, error) {
			if b, ok := files[p]; ok {
				return b, nil
			}
			return nil, os.ErrNotExist
		},
		LookupUID: func(string) (int, error) { return 1500, nil },
		NewID:     func() string { return "launch-1" }}
	return s, f, files
}

func darwinRequest() Request {
	return Request{Type: "launch.request", User: "agent1", Argv: []string{"/usr/bin/true"}}
}

// prepare names the published box only once the installed plist is the
// published template rendered for this agent and this node, byte for byte.
func TestDarwinPrepareNamesThePublishedBox(t *testing.T) {
	s, _, _ := newDarwinServer(t, jobPrint(box1, "not running", 0, 3, "agent1"))
	l, err := s.prepare(context.Background(), PeerCred{PID: 7, UID: 501, GID: 20}, darwinRequest())
	require.NoError(t, err)
	want, err := nodeunit.BoxProfile("agent1")
	require.NoError(t, err)
	require.Equal(t, want, l.Box)
	require.Equal(t, "launch-1", l.ID)
	require.Equal(t, 1500, l.UID)
	require.Equal(t, PeerCred{PID: 7, UID: 501, GID: 20}, l.Requester)
	require.Empty(t, l.Profile.Kind, "a Mac launch carries no systemd profile")
}

func TestDarwinPrepareRefuses(t *testing.T) {
	idle := jobPrint(box1, "not running", 0, 3, "agent1")
	path, _ := nodeunit.BoxPlistPath("agent1")
	other, err := nodeunit.RenderBoxPlist("agent1", os.Geteuid()+1)
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		print string
		edit  func(files map[string][]byte, r *Request)
	}{
		"a running box":         {print: jobPrint(box1, "running", 901, 3, "agent1")},
		"a box as another user": {print: jobPrint(box1, "not running", 0, 3, "root")},
		"no installed plist":    {print: idle, edit: func(f map[string][]byte, _ *Request) { delete(f, path) }},
		"a plist with a key added": {print: idle, edit: func(f map[string][]byte, _ *Request) {
			f[path] = []byte(strings.Replace(string(f[path]), "<key>RunAtLoad</key>", "<key>Debug</key><true/><key>RunAtLoad</key>", 1))
		}},
		"a plist for another node":  {print: idle, edit: func(f map[string][]byte, _ *Request) { f[path] = []byte(other) }},
		"a workspace a box has not": {print: idle, edit: func(_ map[string][]byte, r *Request) { r.Workspace = "/srv/agents/agent1" }},
	} {
		s, _, files := newDarwinServer(t, tc.print)
		req := darwinRequest()
		if tc.edit != nil {
			tc.edit(files, &req)
		}
		_, err := s.prepare(context.Background(), PeerCred{}, req)
		require.Error(t, err, name)
	}

	s, _, _ := newDarwinServer(t, idle)
	s.LookupUID = func(string) (int, error) { return 0, errors.New("no such user") }
	_, err = s.prepare(context.Background(), PeerCred{}, darwinRequest())
	require.Error(t, err, "an agent account that does not resolve")
}

// A started box has a pid and a run but no cgroup: observe records the
// pid and (label, runs) and hands that launch to the handshake.
func TestDarwinObserveRecordsTheJobWithoutACgroup(t *testing.T) {
	s, _, _ := newDarwinServer(t, jobPrint(box1, "running", 901, 4, "agent1"))
	l := Launch{ID: "launch-1", User: "agent1"}
	code, err := s.observe(context.Background(), &l)
	require.NoError(t, err)
	require.Empty(t, code)
	require.Equal(t, uint32(901), l.MainPID)
	require.Equal(t, box1+"#4", l.InvocationID)
	require.Empty(t, l.ControlGroup)
	require.Equal(t, l, s.Handshake.(*handshakeSaw).got)

	s, _, _ = newDarwinServer(t, jobPrint(box1, "not running", 0, 4, "agent1"))
	code, err = s.observe(context.Background(), &Launch{ID: "launch-1", User: "agent1"})
	require.Error(t, err, "a box with no pid has nothing to read back")
	require.Equal(t, CodeStart, code)
}
