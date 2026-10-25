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

package nodelaunch

import (
	"crypto"
	"crypto/ecdsa"
	"errors"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/nodereadback"
	"github.com/aflock-ai/rookery/cilock/internal/nodereceipt"
)

// statement is the launch-boundary/v4 statement for l and the principal it
// names: the read-back of the unit's main process, under nodePub.
func (r *Receipts) statement(l Launch, h nodectl.Hello, session *ecdsa.PublicKey, nodePub crypto.PublicKey) ([]byte, string, error) {
	launch, err := r.readBack(l, h, session)
	if err != nil {
		return nil, "", err
	}
	stmt, err := nodereceipt.Statement(launch, nodePub)
	return stmt, launch.Principal, err
}

// readBack turns one snapshot of the unit's main process into the receipt's launch.
func (r *Receipts) readBack(l Launch, h nodectl.Hello, session *ecdsa.PublicKey) (nodereceipt.Launch, error) {
	pid := int(l.MainPID)
	snapshot := r.Snapshot
	if snapshot == nil {
		snapshot = nodereadback.Snapshot
	}
	f, err := snapshot(pid)
	if err != nil {
		return nodereceipt.Launch{}, err
	}
	mounts, err := nodereadback.Mounts(pid, f.Mountinfo, f.HostMountinfoBefore, f.HostMountinfo, f.MountinfoErr,
		errors.Join(f.HostMountinfoBeforeErr, f.HostMountinfoErr), f.DeniedReal)
	if err != nil {
		return nodereceipt.Launch{}, err
	}
	facts, denied := nodereadback.Readback(f, nodereadback.Expect{
		UID: uint64(l.UID), ControlGroup: l.ControlGroup, Denied: deniedPaths()}) // #nosec G115 -- prepare refuses a uid below 1000
	same := "unknown"
	if r.SameUID != nil {
		same = r.SameUID(l.UID, l.ControlGroup)
	}
	principal, err := r.principal(l.User)
	if err != nil {
		return nodereceipt.Launch{}, err
	}
	out := nodereceipt.Launch{
		ID: l.ID, Principal: principal, SessionKey: session, StartedAt: l.StartedAt, Host: r.Host, Profile: l.Profile, UID: l.UID, Argv: l.Argv,
		// The ctl hello carries no #! chain: the shim refuses an agent that is
		// not an ELF binary, so every agent it lets through is native, [].
		Hello: nodeevidence.Hello{Type: nodeevidence.MsgHello, AgentExeSHA256: h.AgentExeSHA256,
			CilockExeSHA256: h.CilockExeSHA256, EnvNamesSHA256: h.EnvNamesSHA256,
			Interpreters: []nodeevidence.InterpreterDigest{}},
		Cgroup: l.ControlGroup, MainPID: pid, SameUIDOutsideUnit: same, Mounts: &mounts,
	}
	for _, x := range facts {
		out.Readback = append(out.Readback, nodeevidence.Fact{Fact: x.Fact, Value: x.Value, Status: x.Status, Source: x.Source})
	}
	for _, d := range denied {
		out.Denied = append(out.Denied, nodeevidence.DeniedPath{Path: d.Path, Kind: d.Kind, Status: d.Status, Source: d.Source})
	}
	return out, nil
}

// deniedPaths is profile v1's denied set, each with its shared kind.
func deniedPaths() []nodereadback.DeniedPath {
	out := make([]nodereadback.DeniedPath, 0, len(nodeevidence.RequiredDeniedPaths))
	for _, p := range nodeevidence.RequiredDeniedPaths {
		out = append(out, nodereadback.DeniedPath{Path: p, Kind: nodeevidence.DeniedPathKind[p]})
	}
	return out
}
