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
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/stretchr/testify/require"
)

const nodeUID = 991

// startCtl serves a Ctl over loopback TCP with the peer uid the test names,
// standing in for SO_PEERCRED.
func startCtl(t *testing.T, peer int) (string, *Proxy) {
	t.Helper()
	h := newHarness(t, nil)
	ctl := &Ctl{Proxy: h.p, NodeUID: nodeUID, PeerUID: func(net.Conn) (int, error) { return peer, nil },
		Status: Status{PID: 42, UID: 993, ExeSHA256: strings.Repeat("a", 64), AllowlistSHA256: strings.Repeat("b", 64), ListenerInode: 7}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- ctl.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close(); require.NoError(t, <-done) })
	return ln.Addr().String(), h.p
}

// ask sends one request line and returns the whole reply.
func ask(t *testing.T, addr, req string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer c.Close()
	_, err = io.WriteString(c, req+"\n")
	require.NoError(t, err)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c) // a refused peer may see a reset rather than EOF; either way it gets no bytes
	return string(b)
}

func TestCtlAnswersTheNodeOnly(t *testing.T) {
	addr, _ := startCtl(t, nodeUID)
	var s Status
	require.NoError(t, nodectl.Read(nodectl.NewReader(strings.NewReader(ask(t, addr, `{"type":"status"}`))), &s))
	require.Equal(t, Status{Type: CtlStatus, PID: 42, UID: 993, ExeSHA256: strings.Repeat("a", 64),
		AllowlistSHA256: strings.Repeat("b", 64), ListenerInode: 7}, s)

	var r ReportReply
	require.NoError(t, json.Unmarshal([]byte(ask(t, addr, `{"type":"report"}`)), &r))
	require.Equal(t, CtlReport, r.Type)
	require.Equal(t, nodeevidence.StatusObserved, r.Report.Status)
	require.Equal(t, uint64(7), r.Report.ListenerInode)

	require.Contains(t, ask(t, addr, `{"type":"shutdown"}`), `"refuse"`)
	for _, bad := range []string{`{"type":"status","x":1}`, `{"type":"status"}{}`, `not json`} {
		require.Empty(t, ask(t, addr, bad), bad)
	}

	other, _ := startCtl(t, 1000) // the agent, or anyone but the node
	require.Empty(t, ask(t, other, `{"type":"report"}`), "a peer that is not the node gets nothing")
}

// brokenListener fails every Accept, as a listener out of descriptors does.
type brokenListener struct{ net.Listener }

func (brokenListener) Accept() (net.Conn, error) {
	return nil, errors.New("accept: too many open files")
}
func (brokenListener) Close() error { return nil }

// Either server stopping stops the other and is an error: a proxy whose
// control socket died must not keep forwarding with nobody able to read it.
func TestRunStopsBothServersWhenEitherStops(t *testing.T) {
	h := newHarness(t, nil)
	h.p.Close() // the harness's own Serve; Run gets a fresh proxy and listener below
	p, err := New(h.p.cfg)
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctl := &Ctl{Proxy: p, NodeUID: nodeUID, PeerUID: func(net.Conn) (int, error) { return nodeUID, nil }}
	err = Run(context.Background(), p, ln, ctl, brokenListener{})
	require.ErrorContains(t, err, "too many open files")
	_, err = net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	require.Error(t, err, "the proxy's listener is closed with the control socket")

	p2, err := New(h.p.cfg)
	require.NoError(t, err)
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctlLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, Run(ctx, p2, ln2, &Ctl{Proxy: p2, NodeUID: nodeUID, PeerUID: func(net.Conn) (int, error) { return nodeUID, nil }}, ctlLn), "a stop signal is a clean stop")
	_, err = net.DialTimeout("tcp", ctlLn.Addr().String(), time.Second)
	require.Error(t, err, "the control socket is closed with the proxy")
}

// Run can close the proxy before its Serve goroutine starts; the listener
// Serve is then handed must not stay open and accepting into the void.
func TestServeAfterCloseClosesTheListener(t *testing.T) {
	h := newHarness(t, nil)
	p, err := New(h.p.cfg)
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p.Close()
	require.ErrorIs(t, p.Serve(ln), net.ErrClosed)
	_, err = net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	require.Error(t, err)
}

func TestWorstCaseReportFitsTheReplyBound(t *testing.T) {
	allow := make([]nodeevidence.Endpoint, 0, nodeevidence.MaxAllowlist)
	for i := range nodeevidence.MaxAllowlist {
		label := strings.Repeat(string(rune('a'+i%26)), 63)
		allow = append(allow, nodeevidence.Endpoint{Host: label + "." + label + "." + label + "." + strings.Repeat("z", 61), Port: 10000 + i})
	}
	l := newLedger(allow, 1<<63)
	for i := range nodeevidence.MaxEgressConnections + 1 {
		tu := l.open(i%len(allow), []string{"h2", "http/1.1", "x"})
		tu.up.Add(1 << 62)
		tu.down.Add(1 << 62)
		l.finish(tu)
	}
	for range 10 {
		l.refuse(nodeevidence.RefusedNotAllowlisted)
	}
	b, err := json.Marshal(ReportReply{Type: CtlReport, Report: l.report()})
	require.NoError(t, err)
	t.Logf("worst-case reply: %d bytes", len(b))
	require.Less(t, len(b), MaxReplyBytes)
	require.Greater(t, len(b), MaxReplyBytes/4, "the fixture is near the worst case, not trivially small")
}
