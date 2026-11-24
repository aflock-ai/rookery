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
	"context"
	"encoding/json"
	"io"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// askStatus sends line on a pipe to answerStatus and returns what came back.
func askStatus(t *testing.T, s *Server, line string) []byte {
	t.Helper()
	srv, cli := net.Pipe()
	defer func() { _ = cli.Close() }()
	go s.answerStatus(srv)
	_ = cli.SetDeadline(time.Now().Add(eventWait))
	go func() { _, _ = io.WriteString(cli, line) }()
	out, _ := io.ReadAll(bufio.NewReader(cli))
	return out
}

// node.status reports the process's own URLs and key and every registered
// launch, and its JSON carries exactly the members the wire type names, so
// no argv, workspace, key or token can ride along.
func TestNodeStatusReportsTheRegistryAndNothingSecret(t *testing.T) {
	s, _, _, _ := newServer(t)
	started := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	s.Status = nodeevidence.NodeStatus{PID: 812, StartedAt: started, PlatformURL: "https://p", TSAURL: "https://p/tsa", NodeKeySHA256: "ab"}
	empty := askStatus(t, s, `{"type":"node.status"}`+"\n")
	require.Contains(t, string(empty), `"launches":[]`, "present when nothing runs")

	_, done := waitLaunch(t, s, false)
	<-done
	var got nodeevidence.NodeStatus
	raw := askStatus(t, s, `{"type":"node.status"}`+"\n")
	require.NoError(t, json.Unmarshal(raw, &got))
	l := got.Launches
	require.Len(t, l, 1)
	require.False(t, l[0].StartedAt.IsZero())
	l[0].StartedAt = time.Time{}
	require.Equal(t, nodeevidence.NodeStatus{Type: nodeevidence.MsgNodeStatusRes, PID: 812, StartedAt: started,
		PlatformURL: "https://p", TSAURL: "https://p/tsa", NodeKeySHA256: "ab",
		Launches: []nodeevidence.StatusLaunch{{LaunchID: "launch-1", User: "agent1", Unit: "cilock-agent@agent1.service",
			InvocationID: invocation1, MainPID: 4242, ReceiptGitoid: fakeIssued.gitoid}}}, got)

	var members map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &members))
	var launch []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(members["launches"], &launch))
	keys := func(m map[string]json.RawMessage) string {
		k := make([]string, 0, len(m))
		for n := range m {
			k = append(k, n)
		}
		sort.Strings(k)
		return strings.Join(k, ",")
	}
	require.Equal(t, "launches,node_key_sha256,pid,platform_url,started_at,tsa_url,type", keys(members))
	require.Equal(t, "invocation_id,launch_id,main_pid,receipt_gitoid,started_at,unit,user", keys(launch[0]))
}

// The 0666 socket answers one request type and nothing else: any other
// type, an extra member, trailing data, or an oversized line
// gets no answer.
func TestNodeStatusAnswersOnlyItsOneRequest(t *testing.T) {
	s, _, _, _ := newServer(t)
	for name, line := range map[string]string{
		"launch request": `{"type":"launch.request","user":"agent1","argv":["/bin/true"],"workspace":""}` + "\n",
		"extra member":   `{"type":"node.status","user":"agent1"}` + "\n",
		"trailing":       `{"type":"node.status"}{}` + "\n",
		"oversized":      `{"type":"node.status","x":"` + strings.Repeat("a", maxStatusRequest) + `"}` + "\n",
		"not json":       "node.status\n",
	} {
		require.Empty(t, askStatus(t, s, line), name)
	}
}

// ServeStatus stops when its context ends.
func TestServeStatusEndsWithItsContext(t *testing.T) {
	s, _, _, _ := newServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.ServeStatus(ctx, ln) }()
	cancel()
	require.ErrorIs(t, within(t, eventWait, func() error { return <-errc }), context.Canceled)
}

// With a ProcView reader set, node.status carries what it read at the time
// of the request (#15247); without one the member is absent.
func TestNodeStatusReportsTheProcView(t *testing.T) {
	s, _, _, _ := newServer(t)
	view := nodeevidence.ProcViewHidepid
	s.ProcView = func() string { return view }
	var got nodeevidence.NodeStatus
	require.NoError(t, json.Unmarshal(askStatus(t, s, `{"type":"node.status"}`+"\n"), &got))
	require.Equal(t, nodeevidence.ProcViewHidepid, got.ProcView)
	view = nodeevidence.ProcViewFull
	require.NoError(t, json.Unmarshal(askStatus(t, s, `{"type":"node.status"}`+"\n"), &got))
	require.Equal(t, nodeevidence.ProcViewFull, got.ProcView, "read per request, not at start")
}
