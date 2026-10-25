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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/nodereceipt"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

const (
	macLaunchID  = "0b4f8f2e-3c1a-4d6e-9f00-123456789abc"
	macPrincipal = "spiffe://agents.testifysec.dev/tenant/9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a/agent/1d2c3b4a-5f6e-4d7c-8b9a-0a1b2c3d4e5f"
)

var socketFacts = []nodeevidence.Fact{
	{Fact: nodeevidence.FactStartSocketMode, Value: "0600", Status: nodeevidence.StatusObserved, Source: "node:/lstat"},
	{Fact: nodeevidence.FactStartSocketOwnerIsNode, Value: "true", Status: nodeevidence.StatusObserved, Source: "node:/lstat"},
}

// macReceipts issues receipts for a box whose job is this test's parent and
// whose agent pid is this process, as the ctl handshake admits them.
func macReceipts(t *testing.T) (*Receipts, Launch, *[]byte, *string) {
	t.Helper()
	node, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uploaded, sockRead := new([]byte), new(string)
	r := &Receipts{
		Mac:    nodeevidence.HostDarwin{OS: "darwin", OSVersion: "27.2", Kernel: "Darwin 27.2.0", Launchd: "7.0.0"},
		Signer: cryptoutil.NewECDSASigner(node, crypto.SHA256),
		TSA:    timestamp.FakeTimestamper{T: time.Now()},
		Upload: func(_ context.Context, env []byte) (string, error) {
			*uploaded = append([]byte(nil), env...)
			return nodereceipt.Gitoid(env), nil
		},
		StartSocket: func(path string, euid int) ([]nodeevidence.Fact, error) {
			*sockRead = path + " " + strconv.Itoa(euid)
			return append([]nodeevidence.Fact(nil), socketFacts...), nil
		},
		Principal: func(string) (string, error) { return macPrincipal, nil },
		Sandbox: func(pid int, agent string) nodeevidence.Sandbox {
			return observedSandbox(pid)
		},
	}
	box, err := nodeunit.BoxProfile("agent1")
	require.NoError(t, err)
	l := Launch{ID: macLaunchID, User: "agent1", UID: os.Geteuid(), Argv: []string{"/usr/bin/true"}, Box: box,
		StartedAt: time.Now(), MainPID: uint32(os.Getppid()), InvocationID: box1 + "#4", AgentPID: os.Getpid(), // #nosec G115 -- a pid fits
		receipt: new(issued)}
	return r, l, uploaded, sockRead
}

func observedSandbox(pid int) nodeevidence.Sandbox {
	return nodeevidence.Sandbox{Status: nodeevidence.StatusObserved, Source: sandboxSource, PID: pid, NetworkIP: "denied",
		DeniedPaths: []nodeevidence.SandboxDenied{{Path: "/var/run/docker.sock", Status: "denied"}, {Path: "/Library/Keychains/System.keychain", Status: "denied"}}}
}

// The receipt a Mac node issues is a launch-boundary/v5 statement naming the
// box, the job's run and pid, the agent pid, the start socket's read-back,
// the agent pid's uid and its sandbox as read on that pid.
func TestDarwinReceiptIsAV5StatementOnTheAgentPid(t *testing.T) {
	r, l, uploaded, sockRead := macReceipts(t)
	require.NoError(t, r.OnHello(context.Background(), l, darwinHello()))
	require.Equal(t, nodereceipt.Gitoid(*uploaded), l.receipt.gitoid)
	require.Equal(t, macPrincipal, l.receipt.principal)
	require.Equal(t, "/var/db/cilockd-box/agent1.start.sock "+strconv.Itoa(os.Geteuid()), *sockRead)

	var e dsse.Envelope
	require.NoError(t, json.Unmarshal(*uploaded, &e))
	var st intoto.Statement
	require.NoError(t, json.Unmarshal(e.Payload, &st))
	require.Equal(t, nodeevidence.BoundaryV5PredicateType, st.PredicateType)
	var p nodeevidence.LaunchBoundaryV5
	require.NoError(t, json.Unmarshal(st.Predicate, &p))
	require.Equal(t, l.Box, p.Profile)
	require.Equal(t, r.Mac, p.Host)
	require.Equal(t, nodeevidence.LaunchdJob{Label: box1, Runs: 4, PID: os.Getppid(), AgentPID: os.Getpid(), AgentCDHash: darwinHello().AgentCDHash},
		p.Session.Job, "the job names the image the hello measured")
	require.Equal(t, append(socketFacts, nodeevidence.Fact{Fact: nodeevidence.FactUID, Value: strconv.Itoa(os.Geteuid()),
		Status: nodeevidence.StatusObserved, Source: procSource}, signerPlacement), p.Readback)
	require.False(t, nodeevidence.SignerPeerPlacementProven(p.Readback), "the sign.sock peer's placement is the node's word")
	require.Equal(t, nodeevidence.Fact{Fact: "signer_peer_placement", Value: "declared", Status: "configured", Source: "node:/sign.sock"},
		p.Readback[len(p.Readback)-1], "declared, never observed")
	require.Equal(t, observedSandbox(os.Getpid()), p.Sandbox, "read on the agent pid")
	require.Equal(t, "unknown", p.Coverage.SameUIDOutsideUnit, "nothing reads it on a Mac yet, so B9 refuses")
}

func TestDarwinReceiptRefuses(t *testing.T) {
	for name, edit := range map[string]func(*Receipts, *Launch){
		"no agent pid":            func(_ *Receipts, l *Launch) { l.AgentPID = 0 },
		"another box's run":       func(_ *Receipts, l *Launch) { l.InvocationID = box1 + "x#4" },
		"a run that is no number": func(_ *Receipts, l *Launch) { l.InvocationID = box1 + "#four" },
		"an unread start socket": func(r *Receipts, _ *Launch) {
			r.StartSocket = func(string, int) ([]nodeevidence.Fact, error) { return nil, errors.New("not root's") }
		},
		"no principal":     func(r *Receipts, _ *Launch) { r.Principal = func(string) (string, error) { return "", nil } },
		"no darwin host":   func(r *Receipts, _ *Launch) { r.Mac = nodeevidence.HostDarwin{} },
		"no box profile":   func(_ *Receipts, l *Launch) { l.Box = nodeevidence.ProfileSeatbelt{} },
		"the job as agent": func(_ *Receipts, l *Launch) { l.AgentPID = int(l.MainPID) },
	} {
		r, l, uploaded, _ := macReceipts(t)
		edit(r, &l)
		err := r.OnHello(context.Background(), l, darwinHello())
		require.ErrorIs(t, err, ErrReceipt, name)
		require.Empty(t, *uploaded, "%s: nothing is uploaded", name)
		require.Empty(t, l.receipt.gitoid, name)
	}

	r, l, uploaded, _ := macReceipts(t)
	unsigned := darwinHello()
	unsigned.AgentCDHash = ""
	require.ErrorIs(t, r.OnHello(context.Background(), l, unsigned), ErrReceipt, "a receipt never names an unsigned agent")
	require.Empty(t, *uploaded)
}

// With no seam the node runs the pinned reader on the agent pid. This test
// pid has no box sign.sock, so the reading has no 0 control and the row is
// failed: nothing is written as denied that was not read.
func TestDarwinReceiptReadsTheSandboxWithThePinnedReader(t *testing.T) {
	r, l, uploaded, _ := macReceipts(t)
	r.Sandbox = nil
	require.NoError(t, r.OnHello(context.Background(), l, darwinHello()))
	var e dsse.Envelope
	require.NoError(t, json.Unmarshal(*uploaded, &e))
	var st intoto.Statement
	require.NoError(t, json.Unmarshal(e.Payload, &st))
	var p nodeevidence.LaunchBoundaryV5
	require.NoError(t, json.Unmarshal(st.Predicate, &p))
	want := nodeevidence.StatusFailed
	if runtime.GOARCH != "arm64" {
		want = nodeevidence.StatusUnavailable // no reader for an Intel Mac
	}
	require.Equal(t, want, p.Sandbox.Status)
	require.Zero(t, p.Sandbox.PID)
}

// A uid row the kernel cannot answer for, or answers with uids that
// disagree, fails rather than reading as the agent's.
func TestDarwinUIDFactFailsWhatItCannotRead(t *testing.T) {
	require.Equal(t, nodeevidence.StatusObserved, uidFact(os.Getpid()).Status)
	f := uidFact(1 << 30) // no such pid
	require.Equal(t, nodeevidence.StatusFailed, f.Status)
	require.Equal(t, procSource, f.Source)
}

// Each uid is compared: a process whose real or saved uid differs from its
// effective one is neither the agent's (checkCtlPeer) nor an observed uid
// row (Codex on #15494).
func TestDarwinEveryUIDMustAgree(t *testing.T) {
	agent := proc{ppid: 1, ruid: 501, euid: 501, svuid: 501}
	require.True(t, agent.runsAs(501))
	require.Equal(t, nodeevidence.Fact{Fact: nodeevidence.FactUID, Value: "501", Status: nodeevidence.StatusObserved, Source: procSource},
		uidFactOf(agent, nil))
	for name, p := range map[string]proc{
		"real uid differs":  {ppid: 1, ruid: 0, euid: 501, svuid: 501},
		"saved uid differs": {ppid: 1, ruid: 501, euid: 501, svuid: 0},
		"effective differs": {ppid: 1, ruid: 501, euid: 0, svuid: 501},
	} {
		require.False(t, p.runsAs(501), name)
		f := uidFactOf(p, nil)
		require.Equal(t, nodeevidence.StatusFailed, f.Status, name)
	}
	require.Equal(t, nodeevidence.StatusFailed, uidFactOf(proc{}, errors.New("gone")).Status)
}
