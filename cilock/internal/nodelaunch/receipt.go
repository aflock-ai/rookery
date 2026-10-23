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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/nodereadback"
	"github.com/aflock-ai/rookery/cilock/internal/nodereceipt"
)

// ErrReceipt wraps every failure to read back, build, sign or upload a receipt.
var ErrReceipt = errors.New("receipt")

// issued is a receipt the platform holds: gitoid, exact envelope bytes,
// signer's DER SPKI, and the session key its session-key subject commits to.
// The session key lives only here, in the node's memory: it is never written
// to disk, never logged, and never sent to the shim (alps2-node-signer.md
// section 5.1).
type issued struct {
	gitoid     string
	envelope   []byte
	nodeKey    []byte
	sessionKey *ecdsa.PrivateKey
	principal  string // session.principal, the SPIFFE ID the signer requests leaves for
}

// Receipts builds the receipt while the shim waits between hello and go: read
// back, statement, node signature with the TSA's stamp, upload; only then does
// CtlHandshake send go. The cli wires the host versions, signer, TSA and upload.
type Receipts struct {
	Host   nodeevidence.Host
	Signer cryptoutil.Signer // the node key; the receipt's node-key subject is its public key
	TSA    timestamp.Timestamper
	// Upload is nodereceipt.Upload bound to the node's platform URL and tenant.
	Upload func(ctx context.Context, envelope []byte) (gitoid string, err error)
	// Snapshot reads /proc for the main pid; nil is nodereadback.Snapshot.
	Snapshot func(pid int) (nodereadback.Files, error)
	// SameUID answers coverage.same_uid_outside_unit; nil is "unknown", never none-at-launch.
	SameUID func(uid int, unitCgroup string) string
	// Principal names the agent principal enrolled into node custody for a
	// user (session.principal). Nil, an error or "" refuses the launch: no
	// receipt is issued for a session no principal can sign under.
	Principal func(user string) (string, error)
}

// OnHello is CtlHandshake.OnHello. Any failure wraps ErrReceipt and refuses
// the launch; nothing is recorded on l until the platform holds the receipt.
func (r *Receipts) OnHello(ctx context.Context, l Launch, h nodectl.Hello) error {
	got, err := r.issue(ctx, l, h)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReceipt, err)
	}
	*l.receipt = got
	return nil
}

func (r *Receipts) issue(ctx context.Context, l Launch, h nodectl.Hello) (issued, error) {
	if l.receipt == nil || r.Signer == nil || r.Upload == nil {
		return issued{}, errors.New("the node is not configured to issue receipts")
	}
	pub, der, err := signerKey(r.Signer)
	if err != nil {
		return issued{}, err
	}
	// The session key is the node's, generated here before the receipt that
	// commits to it is built.
	session, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return issued{}, err
	}
	launch, err := r.readBack(l, h, &session.PublicKey)
	if err != nil {
		return issued{}, err
	}
	stmt, err := nodereceipt.Statement(launch, pub)
	if err != nil {
		return issued{}, err
	}
	env, err := nodereceipt.Sign(ctx, stmt, r.Signer, r.TSA)
	if err != nil {
		return issued{}, err
	}
	gitoid, err := r.Upload(ctx, env)
	if err != nil {
		return issued{}, err
	}
	if want := nodereceipt.Gitoid(env); gitoid != want {
		return issued{}, fmt.Errorf("upload answered gitoid %q, the signed bytes are %s", gitoid, want)
	}
	return issued{gitoid: gitoid, envelope: env, nodeKey: der, sessionKey: session, principal: launch.Principal}, nil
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

// principal is the agent principal for user, refusing when none is enrolled.
func (r *Receipts) principal(user string) (string, error) {
	if r.Principal == nil {
		return "", errors.New("no agent principal lookup is configured")
	}
	p, err := r.Principal(user)
	if err != nil {
		return "", fmt.Errorf("agent principal for %s: %w", user, err)
	}
	if p == "" {
		return "", fmt.Errorf("no agent principal enrolled for %s", user)
	}
	return p, nil
}

// deniedPaths is profile v1's denied set, each with its shared kind.
func deniedPaths() []nodereadback.DeniedPath {
	out := make([]nodereadback.DeniedPath, 0, len(nodeevidence.RequiredDeniedPaths))
	for _, p := range nodeevidence.RequiredDeniedPaths {
		out = append(out, nodereadback.DeniedPath{Path: p, Kind: nodeevidence.DeniedPathKind[p]})
	}
	return out
}

// signerKey is the signer's own public key and DER SPKI, so the node-key subject is the signing key.
func signerKey(s cryptoutil.Signer) (crypto.PublicKey, []byte, error) {
	v, err := s.Verifier()
	if err != nil {
		return nil, nil, err
	}
	pemBytes, err := v.Bytes()
	if err != nil {
		return nil, nil, err
	}
	pub, err := cryptoutil.UnmarshalPEMToPublicKey(pemBytes)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	return pub, der, err
}
