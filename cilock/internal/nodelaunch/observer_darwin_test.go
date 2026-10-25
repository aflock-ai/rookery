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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/esobserver"
	"github.com/aflock-ai/rookery/cilock/internal/nodereceipt"
	"github.com/stretchr/testify/require"
)

// observerRig is a Mac node whose box job runs as pid 901 and then ends,
// with a fake observer behind report.sock and a recorder for the statement
// that closes the launch.
type observerRig struct {
	s        *Server
	sock     string
	served   chan int                    // the job pid Serve was handed
	report   chan esobserver.Observation // what Serve returns, when sent
	closed   chan nodeevidence.LaunchPrivilege
	order    []string
	listenAt bool // report.sock accepted a connect when the box was started
}

// shimHandshake issues a receipt as OnHello does, with a real session key.
type shimHandshake struct {
	rig *observerRig
	err error
}

func (h shimHandshake) Run(_ context.Context, l Launch) error {
	// The observer spawns the shim only after it is served: a node that
	// reaches the handshake without serving it would wait for a shim that
	// never comes.
	select {
	case pid := <-h.rig.served:
		h.rig.order = append(h.rig.order, "served "+strconv.Itoa(pid))
	case <-time.After(2 * time.Second):
		h.rig.order = append(h.rig.order, "not served")
	}
	h.rig.order = append(h.rig.order, "handshake")
	if h.err != nil {
		return h.err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	*l.receipt = issued{gitoid: "gitoid:blob:sha256:" + strings.Repeat("a", 64), envelope: []byte("{}"), nodeKey: []byte{1}, sessionKey: k}
	return nil
}

func newObserverRig(t *testing.T) *observerRig {
	t.Helper()
	s, _, _ := newDarwinServer(t,
		jobPrint(box1, "not running", 0, 3, "agent1"), // prepare
		jobPrint(box1, "not running", 0, 3, "agent1"), // Start, before the connect
		jobPrint(box1, "running", 901, 4, "agent1"),   // Start sees the new run
		jobPrint(box1, "running", 901, 4, "agent1"),   // observe
		jobPrint(box1, "not running", 0, 4, "agent1"), // the tracker: run 4 ended
	)
	dir, err := os.MkdirTemp("/tmp", "obs") // short: a unix socket path is at most 104 bytes
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	r := &observerRig{s: s, sock: filepath.Join(dir, "report.sock"), served: make(chan int, 1),
		report: make(chan esobserver.Observation, 1), closed: make(chan nodeevidence.LaunchPrivilege, 1)}
	units := s.Units.(*Launchd)
	units.WatchEvery = time.Millisecond
	units.Dial = func(context.Context, string) (io.Closer, error) {
		r.order = append(r.order, "start")
		c, err := net.Dial("unix", r.sock)
		if err == nil {
			r.listenAt = true
			_ = c.Close()
		}
		return closer{}, nil
	}
	s.Handshake = shimHandshake{rig: r}
	s.Observer = &ObserverDoor{
		SocketPath: func(user string) string { require.Equal(t, "agent1", user); return r.sock },
		Serve: func(ln *net.UnixListener, pid int) (esobserver.Observation, error) {
			r.served <- pid
			return <-r.report, nil
		},
		Close: func(_ context.Context, l Launch, lp nodeevidence.LaunchPrivilege) (string, error) {
			require.Equal(t, "launch-1", l.ID)
			r.closed <- lp
			return "gitoid:blob:sha256:" + strings.Repeat("b", 64), nil
		},
		Drain: 2 * time.Second,
	}
	return r
}

// closedWithin is the statement the launch was closed with.
func (r *observerRig) closedWithin(t *testing.T) nodeevidence.LaunchPrivilege {
	t.Helper()
	select {
	case lp := <-r.closed:
		return lp
	case <-time.After(5 * time.Second):
		t.Fatal("the launch was never closed with a statement")
		return nodeevidence.LaunchPrivilege{}
	}
}

func observedReport() esobserver.Observation {
	return esobserver.Observation{
		Report: esobserver.Report{V: 2, Status: esobserver.StatusObserved, ObserverVersion: "0.2.0", SeqTracked: true, RootPID: 950,
			Events: esobserver.Events{Total: 3, Exec: 1, Fork: 1, Exit: 1}, Changes: []esobserver.Change{}},
		Identity: esobserver.Identity{CDHash: strings.Repeat("c", 40), Signing: nodeevidence.ObserverSigningDevelopment},
	}
}

// The node listens on report.sock before it starts the box, serves the
// observer on the job's pid before the shim's handshake (the observer
// spawns the shim only after go), and when the box ends closes the launch
// with the statement built from what the observer reported, on the
// receipt the launch ran under.
func TestDarwinNodeServesTheObserverAndClosesTheLaunch(t *testing.T) {
	r := newObserverRig(t)
	r.report <- observedReport()
	res, e := r.s.handle(context.Background(), PeerCred{PID: 7, UID: 501, GID: 20}, darwinRequest())
	require.Nil(t, res.Refusal)
	require.True(t, r.listenAt, "report.sock was listening when the box started")
	require.Equal(t, []string{"start", "served 901", "handshake"}, r.order, "served on the job's pid, after the start and before the shim")
	<-e.done
	lp := r.closedWithin(t)
	require.Equal(t, esobserver.Statement(observedReport(), "launch-1", "gitoid:blob:sha256:"+strings.Repeat("a", 64)), lp)
	require.Equal(t, nodeevidence.StatusObserved, lp.Status)
	require.Equal(t, int64(950), lp.RootPID)
	require.Equal(t, "gitoid:blob:sha256:"+strings.Repeat("b", 64), e.privilege)
	require.NoError(t, e.privilegeErr)
	_, err := os.Lstat(r.sock)
	require.ErrorIs(t, err, os.ErrNotExist, "report.sock is gone once the observer is served")
}

// An observer that is not ES-entitled, or not signed as the node requires,
// never earns a measured statement: the launch closes unavailable, with no
// observer, no counts, no root and no rows, whatever the report said.
func TestDarwinNodeClosesUnavailableWithoutAnEntitledObserver(t *testing.T) {
	for name, obs := range map[string]esobserver.Observation{
		"not entitled": {Report: esobserver.Report{V: 2, Status: esobserver.StatusUnavailable,
			Reason: "the observer answered without the handshake: es_new_descendants_client: not entitled"}},
		"unsigned": {Report: esobserver.Report{V: 1, Status: esobserver.StatusUnavailable,
			Reason: "the observer failed its code-signature check: not signed"}},
		"observed, but no identity read": func() esobserver.Observation {
			o := observedReport()
			o.Identity = esobserver.Identity{}
			return o
		}(),
	} {
		r := newObserverRig(t)
		r.report <- obs
		res, e := r.s.handle(context.Background(), PeerCred{}, darwinRequest())
		require.Nil(t, res.Refusal, name)
		<-e.done
		lp := r.closedWithin(t)
		require.Equal(t, nodeevidence.LaunchPrivilege{LaunchID: "launch-1", ReceiptGitoid: "gitoid:blob:sha256:" + strings.Repeat("a", 64),
			Status: nodeevidence.StatusUnavailable, Observer: nodeevidence.PrivilegeObserver{Client: nodeevidence.ObserverClientDescendants},
			Changes: []nodeevidence.PrivilegeChange{}, RootExecs: []nodeevidence.PrivilegeExec{}}, lp, name)
	}
}

// A report still open when the box has ended is not a report of the run:
// once Drain passes, the launch closes failed, never observed.
func TestDarwinNodeClosesFailedWhenTheReportOutlivesTheBox(t *testing.T) {
	r := newObserverRig(t)
	r.s.Observer.Drain = 10 * time.Millisecond
	t.Cleanup(func() { r.report <- observedReport() }) // let the fake Serve return
	_, e := r.s.handle(context.Background(), PeerCred{}, darwinRequest())
	<-e.done
	lp := r.closedWithin(t)
	require.Equal(t, nodeevidence.StatusFailed, lp.Status)
	require.Zero(t, lp.RootPID)
	require.Empty(t, lp.Observer.CDHash)
}

// A launch that fails gets no statement (there is no receipt to close), and
// its report.sock is closed, so a late observer has nothing to connect to.
func TestDarwinFailedLaunchClosesTheReportSocket(t *testing.T) {
	r := newObserverRig(t)
	r.s.Handshake = shimHandshake{rig: r, err: errors.New("the shim did not connect")}
	accepting := make(chan struct{})
	r.s.Observer.Serve = func(ln *net.UnixListener, pid int) (esobserver.Observation, error) {
		r.served <- pid
		defer close(accepting)
		for { // the rig's own probe connect is queued; only a closed report.sock ends this
			c, err := ln.AcceptUnix()
			if err != nil {
				return esobserver.Observation{}, err
			}
			_ = c.Close()
		}
	}
	res, e := r.s.handle(context.Background(), PeerCred{}, darwinRequest())
	require.Equal(t, CodeHandshake, res.Refusal.Code)
	require.Nil(t, e)
	select {
	case <-accepting:
	case <-time.After(5 * time.Second):
		t.Fatal("report.sock is still accepting after the launch failed")
	}
	_, err := os.Lstat(r.sock)
	require.ErrorIs(t, err, os.ErrNotExist)
	select {
	case lp := <-r.closed:
		t.Fatalf("a failed launch was closed with %+v", lp)
	default:
	}
}

// report.sock that cannot be listened on refuses the launch before the box
// starts: a box whose observer has nowhere to report runs nothing.
func TestDarwinNodeRefusesWithoutAReportSocket(t *testing.T) {
	r := newObserverRig(t)
	r.s.Observer.SocketPath = func(string) string { return filepath.Join(r.sock, "no", "such", "dir", "report.sock") }
	res, _ := r.s.handle(context.Background(), PeerCred{}, darwinRequest())
	require.Equal(t, CodeUnit, res.Refusal.Code)
	require.Empty(t, r.order, "the box was not started")
}

// Privilege signs the closing statement under the node key, with the
// receipt's own session-key and node-key subjects, and uploads it.
func TestDarwinPrivilegeIsSignedBesideTheReceipt(t *testing.T) {
	r, l, uploaded, _ := macReceipts(t)
	require.NoError(t, r.OnHello(context.Background(), l, darwinHello()))
	lp := esobserver.Statement(observedReport(), l.ID, l.receipt.gitoid)
	gitoid, err := r.Privilege(context.Background(), l, lp)
	require.NoError(t, err)
	require.Equal(t, nodereceipt.Gitoid(*uploaded), gitoid)

	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(*uploaded, &env))
	v, err := r.Signer.Verifier()
	require.NoError(t, err)
	_, err = env.Verify(dsse.VerifyWithVerifiers(v))
	require.NoError(t, err, "signed by the node key")
	var st intoto.Statement
	require.NoError(t, json.Unmarshal(env.Payload, &st))
	require.Equal(t, nodeevidence.PrivilegePredicateType, st.PredicateType)
	var got nodeevidence.LaunchPrivilege
	require.NoError(t, json.Unmarshal(st.Predicate, &got))
	require.Equal(t, lp, got)
	sessionSHA, err := nodeevidence.SPKIDigest(&l.receipt.sessionKey.PublicKey)
	require.NoError(t, err)
	subjects := map[string]string{}
	for _, s := range st.Subject {
		subjects[s.Name] = s.Digest["sha256"]
	}
	require.Equal(t, sessionSHA, subjects[nodeevidence.SubjectSessionKey], "the session key the receipt committed to")
	require.Len(t, subjects, 2)

	_, err = r.Privilege(context.Background(), Launch{ID: l.ID, receipt: new(issued)}, lp)
	require.Error(t, err, "no receipt, no statement")
	r.Upload = func(context.Context, []byte) (string, error) {
		return "gitoid:blob:sha256:" + strings.Repeat("0", 64), nil
	}
	_, err = r.Privilege(context.Background(), l, lp)
	require.Error(t, err, "an upload that answers another gitoid")
}
