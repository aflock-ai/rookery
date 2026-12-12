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

//go:build linux || darwin

// jade:ring local

package nodeclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

func ended(id string, status int) nodeevidence.LaunchEnded {
	return nodeevidence.LaunchEnded{Type: nodeevidence.MsgLaunchEnded, LaunchID: id,
		EndedAt: time.Date(2026, 10, 18, 20, 5, 0, 0, time.FixedZone("CDT", -5*3600)), ExitStatus: status, Collections: []string{}}
}

// --wait prints the frozen second line in UTC and exits with the agent's
// status, 128+signal included.
func TestWaitPrintsTheFrozenEndLineAndTheAgentsStatus(t *testing.T) {
	for _, status := range []int{0, 3, 137} {
		env := stamped(t, nil)
		n := newNode(t, goodResult(env), ended(launchID, status))
		o := opts(n, filepath.Join(testhome.OwnedDir(t), "receipt.json"))
		o.Wait = true
		var stdout bytes.Buffer
		_, err := Launch(context.Background(), o, &stdout)
		sum := sha256.Sum256(env)
		require.Equal(t, `{"launch_id":"`+launchID+`","receipt_sha256":"`+hex.EncodeToString(sum[:])+`","receipt_gitoid":"`+gitoid(env)+`"}`+"\n"+
			`{"launch_id":"`+launchID+`","ended_at":"2026-10-19T01:05:00Z","exit_status":`+map[int]string{0: "0", 3: "3", 137: "137"}[status]+`}`+"\n", stdout.String())
		require.True(t, (<-n.req).Wait)
		if status == 0 {
			require.NoError(t, err)
			continue
		}
		var exit *ExitError
		require.True(t, errors.As(err, &exit), "status %d", status)
		require.Equal(t, status, exit.ExitCode())
	}
}

// An end for another launch, a malformed end, or a node that hangs up before
// the end is an error, never exit 0: the agent's end is not known.
func TestWaitRefusesAnEndItCannotTrust(t *testing.T) {
	for name, end := range map[string]any{
		"other launch":       ended("1b4f8f2e-3c1a-4d6e-9f00-123456789abc", 0),
		"status 256":         ended(launchID, 256),
		"negative":           ended(launchID, -1),
		"no ended_at":        nodeevidence.LaunchEnded{Type: nodeevidence.MsgLaunchEnded, LaunchID: launchID},
		"exit_status absent": map[string]any{"type": "launch.ended", "launch_id": launchID, "ended_at": time.Now(), "collections": []string{}},
		"exit_status null":   map[string]any{"type": "launch.ended", "launch_id": launchID, "ended_at": time.Now(), "exit_status": nil, "collections": []string{}},
		"ended_at null":      map[string]any{"type": "launch.ended", "launch_id": launchID, "ended_at": nil, "exit_status": 0, "collections": []string{}},
		"wrong type":         nodeevidence.LaunchEnded{Type: nodeevidence.MsgLaunchResult, LaunchID: launchID, EndedAt: time.Now(), Collections: []string{}},
		"collections absent": map[string]any{"type": "launch.ended", "launch_id": launchID, "ended_at": time.Now(), "exit_status": 0},
		"collections null":   map[string]any{"type": "launch.ended", "launch_id": launchID, "ended_at": time.Now(), "exit_status": 0, "collections": nil},
		"unknown field":      map[string]any{"type": "launch.ended", "launch_id": launchID, "ended_at": time.Now(), "exit_status": 0, "x": 1},
		"hang up":            nil,
	} {
		lines := []any{goodResult(stamped(t, nil))}
		if end != nil {
			lines = append(lines, end)
		}
		n := newNode(t, lines...)
		o := opts(n, "")
		o.Wait = true
		var stdout bytes.Buffer
		_, err := Launch(context.Background(), o, &stdout)
		require.Error(t, err, name)
		var exit *ExitError
		require.False(t, errors.As(err, &exit), name)
		require.Equal(t, 1, bytes.Count(stdout.Bytes(), []byte("\n")), name)
	}
}

// A node that closes without answering, or a dead socket, is a refusal too.
func TestLaunchRefusesWhenTheNodeDoesNotAnswer(t *testing.T) {
	out := filepath.Join(testhome.OwnedDir(t), "receipt.json")
	n := newNode(t)
	_, err := Launch(context.Background(), opts(n, out), &bytes.Buffer{})
	require.Error(t, err)
	_, serr := os.Lstat(out)
	require.True(t, os.IsNotExist(serr))
	_, err = Launch(context.Background(), Options{SocketPath: "/nonexistent/s", Profile: ProfileSystemd, User: "a", Argv: argv, Outfile: out}, &bytes.Buffer{})
	require.Error(t, err)
	_, serr = os.Lstat(out)
	require.True(t, os.IsNotExist(serr), "the claimed file is removed when the socket is dead")
}
