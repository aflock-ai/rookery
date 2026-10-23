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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/nodereadback"
	"github.com/aflock-ai/rookery/cilock/internal/nodereceipt"
	"github.com/stretchr/testify/require"
)

const launchUUID = "0b4f8f2e-3c1a-4d6e-9f00-123456789abc"

// helloHandshake stands in for CtlHandshake: the shim's hello arrives and
// OnHello decides, exactly as converse calls it.
type helloHandshake struct {
	r     *Receipts
	hello nodectl.Hello
	got   Launch
}

func (h *helloHandshake) Run(ctx context.Context, l Launch) error {
	h.got = l
	return h.r.OnHello(ctx, l, h.hello)
}

// fakeUpload records what it was handed; answer, when set, replaces the
// platform's honest reply.
type fakeUpload struct {
	calls  int
	got    []byte
	answer func(env []byte) (string, error)
}

func (u *fakeUpload) upload(_ context.Context, env []byte) (string, error) {
	u.calls, u.got = u.calls+1, append([]byte(nil), env...)
	if u.answer != nil {
		return u.answer(env)
	}
	return nodereceipt.Gitoid(env), nil
}

type failingTSA struct{}

func (failingTSA) Timestamp(context.Context, io.Reader) ([]byte, error) {
	return nil, errors.New("tsa down")
}

type receiptRig struct {
	s       *Server
	units   *fakeUnits
	hs      *helloHandshake
	r       *Receipts
	up      *fakeUpload
	node    *ecdsa.PrivateKey
	hello   nodectl.Hello
	snapPID int
	// principalUser is the user Receipts.Principal was asked about.
	principalUser string
}

const testPrincipal = "spiffe://agents.testifysec.dev/tenant/9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a/agent/1d2c3b4a-5f6e-4d7c-8b9a-0a1b2c3d4e5f"

func newReceiptRig(t *testing.T) *receiptRig {
	t.Helper()
	s, units, _, _ := newServer(t)
	s.NewID = func() string { return launchUUID }
	node, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rig := &receiptRig{s: s, units: units, up: &fakeUpload{}, node: node, hello: goodHello(t)}
	rd := func(n string) []byte {
		b, err := os.ReadFile("../nodereadback/testdata/" + n)
		require.NoError(t, err)
		return b
	}
	files := nodereadback.Files{Status: rd("agent.status"), Cgroup: rd("agent.cgroup"), Mountinfo: rd("agent.mountinfo"),
		NetDev: rd("agent.netdev"), HostMountinfoBefore: rd("host.mountinfo"), HostMountinfo: rd("host.mountinfo"), NetDevIno: 4026534422, HostNetDevIno: 4026532012}
	rig.r = &Receipts{
		Host:     nodeevidence.Host{Kernel: "6.8.0", Systemd: "255.4", Polkit: "124"},
		Signer:   cryptoutil.NewECDSASigner(node, crypto.SHA256),
		TSA:      timestamp.FakeTimestamper{T: time.Now()},
		Upload:   rig.up.upload,
		Snapshot: func(pid int) (nodereadback.Files, error) { rig.snapPID = pid; return files, nil },
		Principal: func(user string) (string, error) {
			rig.principalUser = user
			return testPrincipal, nil
		},
	}
	rig.hs = &helloHandshake{r: rig.r, hello: rig.hello}
	s.Handshake = rig.hs
	return rig
}

func (rig *receiptRig) handle() Result {
	return rig.s.Handle(context.Background(), PeerCred{PID: 7, UID: 1000, GID: 1000}, request())
}

type boundary struct {
	intoto.Statement
	pred nodeevidence.LaunchBoundary
}

// verified checks the result's envelope under the node key it names and
// returns the statement inside.
func verified(t *testing.T, rig *receiptRig, res Result) ([]byte, boundary) {
	t.Helper()
	require.Nil(t, res.Refusal)
	env, err := base64.StdEncoding.Strict().DecodeString(res.ReceiptDSSEB64)
	require.NoError(t, err)
	wantDER, err := x509.MarshalPKIXPublicKey(&rig.node.PublicKey)
	require.NoError(t, err)
	require.Equal(t, base64.StdEncoding.EncodeToString(wantDER), res.NodeKeySPKIDERB64)
	var e dsse.Envelope
	require.NoError(t, json.Unmarshal(env, &e))
	_, err = e.Verify(dsse.VerifyWithVerifiers(cryptoutil.NewECDSAVerifier(&rig.node.PublicKey, crypto.SHA256)))
	require.NoError(t, err)
	require.Len(t, e.Signatures[0].Timestamps, 1, "the receipt carries the TSA's stamp")
	var b boundary
	require.NoError(t, json.Unmarshal(e.Payload, &b.Statement))
	require.NoError(t, json.Unmarshal(b.Predicate, &b.pred))
	return env, b
}

func TestHandleReturnsTheUploadedReceiptForThisLaunch(t *testing.T) {
	rig := newReceiptRig(t)
	res := rig.handle()
	env, b := verified(t, rig, res)
	require.Equal(t, nodeevidence.MsgLaunchResult, res.Type)
	require.Equal(t, launchUUID, res.LaunchID)
	require.Equal(t, 1, rig.up.calls)
	require.Equal(t, rig.up.got, env, "the caller gets exactly the bytes that were uploaded")
	require.Equal(t, nodereceipt.Gitoid(env), res.ReceiptGitoid)
	require.Equal(t, []int{1, 0}, []int{rig.units.started, rig.units.killed}, "started, killed")
	require.Equal(t, 4242, rig.snapPID, "read back the unit's main pid")

	p := b.pred
	session := rig.hs.got.receipt.sessionKey
	require.NotNil(t, session, "the node holds the session key the receipt commits to")
	der, err := x509.MarshalPKIXPublicKey(&session.PublicKey)
	require.NoError(t, err)
	sum := sha256.Sum256(der)
	argv, err := nodeevidence.ArgvDigest(request().Argv)
	require.NoError(t, err)
	require.Equal(t, launchUUID, p.Launch.ID)
	require.Equal(t, 1500, p.Agent.UID)
	require.Equal(t, argv, p.Agent.ArgvSHA256)
	require.Equal(t, hex.EncodeToString(sum[:]), p.Session.KeySHA256)
	require.Equal(t, 4242, p.Session.MainPID)
	require.Equal(t, testPrincipal, p.Session.Principal)
	require.Equal(t, "agent1", rig.principalUser, "the principal is looked up for this launch's user")
	require.Equal(t, nodeevidence.Measured{SHA256: rig.hello.AgentExeSHA256, Source: nodeevidence.SourceShimMeasured}, p.Agent.Exe)
	require.Equal(t, 4242, p.Mounts.PID)
	require.Equal(t, rig.r.Host, p.Host)
	require.Equal(t, "unknown", p.Coverage.SameUIDOutsideUnit, "a nil SameUID is unknown, never none-at-launch")
	require.False(t, p.Launch.UIDExclusive)
	require.Equal(t, []nodeevidence.Interpreter{}, p.Agent.Interpreters)
	require.Contains(t, string(b.Predicate), `"interpreters":[]`, "the ctl hello is ELF-only: an empty chain, not null")
	require.Len(t, p.Readback, 10, "every read-back fact the node judged")
	require.Len(t, p.Denied, len(nodeevidence.RequiredDeniedPaths))
	require.False(t, rig.hs.got.StartedAt.IsZero())
	require.False(t, rig.hs.got.StartedAt.After(rig.units.startAt), "started_at is taken before StartUnit")
	require.Equal(t, rig.hs.got.StartedAt.UTC().Truncate(time.Second), p.Launch.StartedAt)
}

// The session key is the node's, one per launch, and the receipt's
// session-key subject is SHA-256 of its SPKI: no key arrives from the box.
func TestEachLaunchGetsItsOwnNodeHeldSessionKey(t *testing.T) {
	keys := make([]string, 0, 2)
	for range 2 {
		rig := newReceiptRig(t)
		_, b := verified(t, rig, rig.handle())
		session := rig.hs.got.receipt.sessionKey
		require.NotNil(t, session)
		require.Equal(t, elliptic.P256(), session.Curve)
		want, err := nodeevidence.SPKIDigest(&session.PublicKey)
		require.NoError(t, err)
		var subject string
		for _, s := range b.Subject {
			if s.Name == nodeevidence.SubjectSessionKey {
				subject = s.Digest["sha256"]
			}
		}
		require.Equal(t, want, subject)
		require.Equal(t, want, b.pred.Session.KeySHA256)
		require.Equal(t, nodeevidence.KeyCustodyNodeMemory, b.pred.Session.KeyCustody)
		keys = append(keys, want)
	}
	require.NotEqual(t, keys[0], keys[1], "two launches never share a session key")
}

// A refused launch keeps no session key: nothing could ever sign under it.
func TestARefusedLaunchHoldsNoSessionKey(t *testing.T) {
	rig := newReceiptRig(t)
	rig.up.answer = func([]byte) (string, error) { return "", errors.New("platform answered 503") }
	res := rig.handle()
	require.NotNil(t, res.Refusal)
	require.Nil(t, rig.hs.got.receipt.sessionKey)
}

func TestReceiptCarriesWhatSameUIDReports(t *testing.T) {
	rig := newReceiptRig(t)
	gotUID, gotCG := 0, ""
	rig.r.SameUID = func(uid int, cg string) string { gotUID, gotCG = uid, cg; return "none-at-launch" }
	_, b := verified(t, rig, rig.handle())
	require.Equal(t, 1500, gotUID)
	require.Equal(t, "/system.slice/cilock-agent@agent1.service", gotCG)
	require.Equal(t, "none-at-launch", b.pred.Coverage.SameUIDOutsideUnit)
	require.True(t, b.pred.Launch.UIDExclusive)
}

// Every failure from the read-back to the upload is a refusal that carries no
// receipt, kills the unit, and never uploads a receipt it did not finish.
func TestEveryReceiptFailureRefusesKillsAndReturnsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate  func(*receiptRig)
		uploads int
		part    string
	}{
		"snapshot fails": {func(r *receiptRig) {
			r.r.Snapshot = func(int) (nodereadback.Files, error) {
				return nodereadback.Files{}, errors.New("opening /proc/4242: ESRCH")
			}
		}, 0, "ESRCH"},
		"no host versions": {func(r *receiptRig) { r.r.Host = nodeevidence.Host{} }, 0, "host"},
		"tsa down":         {func(r *receiptRig) { r.r.TSA = failingTSA{} }, 0, "tsa down"},
		"no tsa":           {func(r *receiptRig) { r.r.TSA = nil }, 0, "sign"},
		"no signer":        {func(r *receiptRig) { r.r.Signer = nil }, 0, "configured"},
		"no upload":        {func(r *receiptRig) { r.r.Upload = nil }, 0, "configured"},
		"same uid garbage": {func(r *receiptRig) { r.r.SameUID = func(int, string) string { return "" } }, 0, "same_uid"},
		// Until tier B lands no user has a principal, so every launch is refused.
		"no principal lookup": {func(r *receiptRig) { r.r.Principal = nil }, 0, "principal"},
		"no principal enrolled": {func(r *receiptRig) {
			r.r.Principal = func(string) (string, error) { return "", errors.New("no agent principal enrolled for agent1") }
		}, 0, "principal"},
		"principal lookup answers nothing": {func(r *receiptRig) {
			r.r.Principal = func(string) (string, error) { return "", nil }
		}, 0, "principal"},
		"upload fails": {func(r *receiptRig) {
			r.up.answer = func([]byte) (string, error) { return "", errors.New("platform answered 503") }
		}, 1, "503"},
		"upload names other bytes": {func(r *receiptRig) {
			r.up.answer = func([]byte) (string, error) { return nodereceipt.Gitoid([]byte("other")), nil }
		}, 1, "gitoid"},
	} {
		rig := newReceiptRig(t)
		tc.mutate(rig)
		res := rig.handle()
		require.NotNil(t, res.Refusal, name)
		require.Equal(t, CodeReceipt, res.Refusal.Code, name)
		require.Contains(t, res.Refusal.Message, tc.part, name)
		require.Empty(t, res.ReceiptGitoid+res.ReceiptDSSEB64+res.NodeKeySPKIDERB64, name)
		require.Equal(t, tc.uploads, rig.up.calls, name)
		require.Equal(t, 1, rig.units.killed, name)
	}
}

// The mount read-back refuses a pid below 1; Handle never gets there with
// one, so call OnHello directly and check nothing is uploaded.
func TestOnHelloRefusesAMountReadOfNoProcess(t *testing.T) {
	rig := newReceiptRig(t)
	l := Launch{ID: launchUUID, User: "agent1", UID: 1500, Argv: []string{"/usr/bin/true"},
		ControlGroup: "/system.slice/cilock-agent@agent1.service", StartedAt: time.Now(), receipt: new(issued)}
	err := rig.r.OnHello(context.Background(), l, rig.hello)
	require.ErrorIs(t, err, ErrReceipt)
	require.Zero(t, rig.up.calls)
	require.Empty(t, l.receipt.gitoid)
}

// On the wire a result is a launch.result with exactly one of a refusal and a
// receipt, and nothing launch.result does not define.
func TestWireResultIsALaunchResultWithOneOfRefusalAndReceipt(t *testing.T) {
	ok := newReceiptRig(t)
	bad := newReceiptRig(t)
	bad.r.TSA = failingTSA{}
	for name, res := range map[string]Result{"receipt": ok.handle(), "refusal": bad.handle()} {
		var buf bytes.Buffer
		require.NoError(t, writeResult(&buf, res), name)
		dec := json.NewDecoder(strings.NewReader(buf.String()))
		dec.DisallowUnknownFields()
		var got nodeevidence.LaunchResult
		require.NoError(t, dec.Decode(&got), name)
		require.Equal(t, nodeevidence.MsgLaunchResult, got.Type, name)
		hasReceipt := got.ReceiptGitoid != "" && got.ReceiptDSSEB64 != "" && got.NodeKeySPKIDERB64 != ""
		require.True(t, (got.Refusal != nil) != hasReceipt, name)
		require.Equal(t, name == "receipt", hasReceipt, name)
	}
}

// pipeHandshake runs the real converse against a shim that sends its hello
// and then hangs up once told to.
type pipeHandshake struct {
	r              *Receipts
	hello          nodectl.Hello
	hangup, closed chan struct{}
}

func (p *pipeHandshake) Run(ctx context.Context, l Launch) error {
	node, shimEnd := net.Pipe()
	defer node.Close()
	go func() {
		var spec nodectl.Spec
		_ = nodectl.Read(nodectl.NewReader(shimEnd), &spec)
		_ = nodectl.Write(shimEnd, p.hello)
		<-p.hangup
		_ = shimEnd.Close()
		close(p.closed)
	}()
	return CtlHandshake{OnHello: p.r.OnHello}.converse(ctx, node, l)
}

// The receipt is uploaded, then the shim is gone before go: a refusal with no
// receipt, the unit killed, and exactly one upload.
func TestUploadedButGoNotSentIsARefusalAndKillsTheUnit(t *testing.T) {
	rig := newReceiptRig(t)
	ph := &pipeHandshake{r: rig.r, hello: rig.hello, hangup: make(chan struct{}), closed: make(chan struct{})}
	rig.s.Handshake = ph
	rig.up.answer = func(env []byte) (string, error) { close(ph.hangup); <-ph.closed; return nodereceipt.Gitoid(env), nil }
	res := rig.handle()
	require.NotNil(t, res.Refusal)
	require.Equal(t, CodeHandshake, res.Refusal.Code)
	require.Empty(t, res.ReceiptGitoid+res.ReceiptDSSEB64+res.NodeKeySPKIDERB64)
	require.Equal(t, 1, rig.up.calls)
	require.Equal(t, 1, rig.units.killed)
}
