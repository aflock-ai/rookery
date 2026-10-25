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

package nodelaunch

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/launchdbox"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/nodereceipt"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/sbcheck"
)

// statement is the launch-boundary/v5 statement for a Mac box and the
// principal it names, under nodePub.
func (r *Receipts) statement(l Launch, h nodectl.Hello, session *ecdsa.PublicKey, nodePub crypto.PublicKey) ([]byte, string, error) {
	launch, err := r.readBack(l, h, session)
	if err != nil {
		return nil, "", err
	}
	stmt, err := nodereceipt.StatementV5(launch, nodePub)
	return stmt, launch.Principal, err
}

// signerPlacement is how this node places a sign.sock peer: by its euid and
// the job alone (checkPeer), so the claim that the peer is in the box is
// declared, configured by the node and never observed. Only the ES tree,
// with 5e, can make it proven (nodeevidence.SignerPeerPlacementProven).
var signerPlacement = nodeevidence.Fact{Fact: nodeevidence.FactSignerPeerPlacement, Value: nodeevidence.PlacementDeclared,
	Status: nodeevidence.StatusConfigured, Source: "node:/sign.sock"}

// procSource is where the uid row is read from: the kernel's kinfo_proc.
const procSource = "node:/sysctl/kern.proc.pid"

// readBack is a Mac box's receipt launch: the box prepare named, the job
// observe recorded with the agent pid the ctl handshake admitted, the start
// socket's mode and owner, the agent pid's uids, and the sign.sock peer's
// placement, declared, and the agent pid's sandbox as the pinned reader
// read it (readSandbox). Nothing reads same_uid_outside_unit on a Mac yet, so it is
// unknown, which B9 refuses: no Mac launch is credited from this alone.
func (r *Receipts) readBack(l Launch, h nodectl.Hello, session *ecdsa.PublicKey) (nodereceipt.LaunchDarwin, error) {
	job, err := launchdJob(l)
	if err != nil {
		return nodereceipt.LaunchDarwin{}, err
	}
	// The image the shim measured and will exec; afterGo holds the pid to it.
	job.AgentCDHash = h.AgentCDHash
	sock, err := nodeunit.BoxStartSocket(l.User)
	if err != nil {
		return nodereceipt.LaunchDarwin{}, err
	}
	read := r.StartSocket
	if read == nil {
		read = launchdbox.ReadStartSocket
	}
	facts, err := read(sock, os.Geteuid())
	if err != nil {
		return nodereceipt.LaunchDarwin{}, fmt.Errorf("reading the start socket: %w", err)
	}
	principal, err := r.principal(l.User)
	if err != nil {
		return nodereceipt.LaunchDarwin{}, err
	}
	sandbox := r.sandbox(job.AgentPID, l.User)
	return nodereceipt.LaunchDarwin{
		ID: l.ID, StartedAt: l.StartedAt, Host: r.Mac, Profile: l.Box, UID: l.UID, Argv: l.Argv, SessionKey: session,
		// The ctl hello carries no #! chain; the darwin shim (5d-3s) must
		// refuse an agent that is not a Mach-O binary, as Linux's refuses
		// anything but ELF, so every agent it lets through is native.
		Hello: nodeevidence.Hello{Type: nodeevidence.MsgHello, AgentExeSHA256: h.AgentExeSHA256,
			CilockExeSHA256: h.CilockExeSHA256, EnvNamesSHA256: h.EnvNamesSHA256,
			Interpreters: []nodeevidence.InterpreterDigest{}},
		Job: job, Readback: append(facts, uidFact(job.AgentPID), signerPlacement), SameUIDOutsideUnit: "unknown", Principal: principal,
		Sandbox: sandbox,
	}, nil
}

// sandboxTimeout bounds one reading: the reader makes a few syscalls.
const sandboxTimeout = 10 * time.Second

// sandbox is the reading of the agent pid's Seatbelt sandbox, taken while
// the shim waits for go. The reader is arm64 only, so an Intel Mac reads
// nothing and the receipt says unavailable, which B4m refuses.
func (r *Receipts) sandbox(pid int, agent string) *nodeevidence.Sandbox {
	if r.Sandbox != nil {
		s := r.Sandbox(pid, agent)
		return &s
	}
	if runtime.GOARCH != "arm64" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), sandboxTimeout)
	defer cancel()
	s := readSandbox(ctx, pid, agent, sbcheck.Read, agentProbe(procOf(pid)))
	return &s
}

// launchdJob is the receipt's job: the box's label, the run and pid observe
// read, and the agent pid. The invocation must be the box's own label.
func launchdJob(l Launch) (nodeevidence.LaunchdJob, error) {
	label, runs, ok := strings.Cut(l.InvocationID, "#")
	n, err := strconv.Atoi(runs)
	if !ok || err != nil || label != l.Box.Label || l.AgentPID < 1 {
		return nodeevidence.LaunchdJob{}, fmt.Errorf("launch invocation %q agent pid %d is not a run of the box %q", l.InvocationID, l.AgentPID, l.Box.Label)
	}
	return nodeevidence.LaunchdJob{Label: label, Runs: n, PID: int(l.MainPID), AgentPID: l.AgentPID}, nil
}

// uidFact is the agent pid's uid as the kernel reports it, observed only
// when the real, effective and saved uids agree; any other reading fails
// the row, which B5 refuses.
func uidFact(pid int) nodeevidence.Fact { return uidFactOf(procOf(pid)) }

func uidFactOf(p proc, err error) nodeevidence.Fact {
	switch {
	case err != nil:
		return nodeevidence.Fact{Fact: nodeevidence.FactUID, Value: err.Error(), Status: nodeevidence.StatusFailed, Source: procSource}
	case !p.runsAs(p.euid):
		return nodeevidence.Fact{Fact: nodeevidence.FactUID, Value: fmt.Sprintf("%d/%d/%d", p.ruid, p.euid, p.svuid),
			Status: nodeevidence.StatusFailed, Source: procSource}
	}
	return nodeevidence.Fact{Fact: nodeevidence.FactUID, Value: strconv.Itoa(p.euid), Status: nodeevidence.StatusObserved, Source: procSource}
}
