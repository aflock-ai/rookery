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
	"bufio"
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
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

const launchID = "0b4f8f2e-3c1a-4d6e-9f00-123456789abc"

var argv = []string{"/usr/bin/claude", "-p", "x"}

// node is the node key every receipt here is signed with, unless a test
// signs with another.
var node = func() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}()

func spki(k *ecdsa.PrivateKey) (string, string) {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(der), hex.EncodeToString(sum[:])
}

// receipt is a signed launch-boundary envelope; mutate edits it before signing.
func receipt(t *testing.T, ts timestamp.Timestamper, mutate func(*nodeevidence.LaunchBoundary, map[string]string)) []byte {
	t.Helper()
	argvSHA, err := nodeevidence.ArgvDigest(argv)
	require.NoError(t, err)
	p := nodeevidence.LaunchBoundary{
		Launch:  nodeevidence.Launch{ID: launchID, StartedAt: time.Date(2026, 10, 18, 20, 0, 0, 0, time.UTC)},
		Profile: nodeevidence.Profile{Unit: "cilock-agent@agent1.service"},
		Agent:   nodeevidence.Agent{UID: 1500, ArgvSHA256: argvSHA},
		Session: nodeevidence.Session{KeySHA256: strings.Repeat("5", 64)},
	}
	_, nodeSHA := spki(node)
	subj := map[string]string{nodeevidence.SubjectSessionKey: strings.Repeat("5", 64), nodeevidence.SubjectNodeKey: nodeSHA}
	if mutate != nil {
		mutate(&p, subj)
	}
	pred, err := json.Marshal(p)
	require.NoError(t, err)
	st := intoto.Statement{Type: intoto.StatementTypeV1, PredicateType: receiptType, Predicate: pred}
	for name, sha := range subj {
		st.Subject = append(st.Subject, intoto.Subject{Name: name, Digest: map[string]string{"sha256": sha}})
	}
	body, err := json.Marshal(st)
	require.NoError(t, err)
	opts := []dsse.SignOption{dsse.SignWithSigners(cryptoutil.NewECDSASigner(node, crypto.SHA256))}
	if ts != nil {
		opts = append(opts, dsse.SignWithTimestampers(ts))
	}
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(body), opts...)
	require.NoError(t, err)
	b, err := json.Marshal(env)
	require.NoError(t, err)
	return b
}

// receiptType is the predicate type receipt signs; a test that changes it
// restores it.
var receiptType = nodeevidence.BoundaryPredicateType

// The launcher reads a v4 and a v6 receipt (v6 is v4 plus the F1d mount
// members) and refuses any other boundary type, the darwin v5 included.
func TestDecodeReceiptReadsV4AndV6Only(t *testing.T) {
	defer func() { receiptType = nodeevidence.BoundaryPredicateType }()
	for typ, ok := range map[string]bool{
		nodeevidence.BoundaryPredicateType:                  true,
		nodeevidence.BoundaryV6PredicateType:                true,
		nodeevidence.BoundaryV5PredicateType:                false,
		"https://aflock.ai/attestations/launch-boundary/v3": false,
	} {
		receiptType = typ
		_, p, err := decodeReceipt(stamped(t, nil))
		if ok {
			require.NoError(t, err, typ)
			require.Equal(t, launchID, p.Launch.ID, typ)
		} else {
			require.Error(t, err, typ)
		}
	}
}

func stamped(t *testing.T, mutate func(*nodeevidence.LaunchBoundary, map[string]string)) []byte {
	return receipt(t, timestamp.FakeTimestamper{T: time.Now()}, mutate)
}

func goodResult(env []byte) nodeevidence.LaunchResult {
	key, _ := spki(node)
	return nodeevidence.LaunchResult{Type: nodeevidence.MsgLaunchResult, LaunchID: launchID,
		ReceiptGitoid: gitoid(env), ReceiptDSSEB64: base64.StdEncoding.EncodeToString(env), NodeKeySPKIDERB64: key}
}

// tampered re-encodes env with a different payload under the same signature
// and recomputes nothing but the gitoid, as an attacker on the wire would.
func tampered(t *testing.T, env []byte) []byte {
	t.Helper()
	var e dsse.Envelope
	require.NoError(t, json.Unmarshal(env, &e))
	e.Payload = append(e.Payload[:len(e.Payload)-1], ' ', '}')
	b, err := json.Marshal(e)
	require.NoError(t, err)
	return b
}

// fakeNode answers one connection with lines and records the request and how
// many connections it saw. The socket sits under /tmp: macOS caps a unix
// socket path at 104 bytes, which testhome.OwnedDir(t) exceeds.
type fakeNode struct {
	path  string
	conns atomic.Int32
	req   chan nodeevidence.LaunchRequest
}

func newNode(t *testing.T, lines ...any) *fakeNode {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cilock-nc-") // jade fleet tmp-reap allowlists this prefix (#25936)
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	n := &fakeNode{path: filepath.Join(dir, "s"), req: make(chan nodeevidence.LaunchRequest, 1)}
	ln, err := net.Listen("unix", n.path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		n.conns.Add(1)
		var req nodeevidence.LaunchRequest
		line, _ := bufio.NewReader(c).ReadBytes('\n')
		_ = json.Unmarshal(line, &req)
		n.req <- req
		for _, l := range lines {
			_ = json.NewEncoder(c).Encode(l)
		}
	}()
	return n
}

func opts(n *fakeNode, outfile string) Options {
	return Options{SocketPath: n.path, NodeUID: os.Getuid(), Profile: ProfileSystemd, User: "agent1", Outfile: outfile, Argv: argv, ResultTimeout: 5 * time.Second}
}

// The launch line is frozen: exactly these members in this order, the hash of
// the exact bytes written to the caller's own 0600 file, and the gitoid of
// those bytes.
func TestLaunchPrintsTheFrozenLineAndWritesTheExactBytes(t *testing.T) {
	env := stamped(t, nil)
	n := newNode(t, goodResult(env))
	out := filepath.Join(testhome.OwnedDir(t), "receipt.json")
	var stdout bytes.Buffer
	_, err := Launch(context.Background(), opts(n, out), &stdout)
	require.NoError(t, err)

	sum := sha256.Sum256(env)
	require.Equal(t, `{"launch_id":"`+launchID+`","receipt_sha256":"`+hex.EncodeToString(sum[:])+
		`","receipt_gitoid":"`+gitoid(env)+`"}`+"\n", stdout.String())
	require.Regexp(t, `^gitoid:blob:sha256:[0-9a-f]{64}$`, gitoid(env))
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, env, got)
	fi, err := os.Stat(out)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	require.Equal(t, nodeevidence.LaunchRequest{Type: "launch.request", User: "agent1", Argv: argv}, <-n.req)
}

// The caller's file is claimed before the node is asked: an existing file or
// a symlink at the path (dangling or not) is a refusal with no connection.
func TestOutfileIsRefusedBeforeTheNodeIsContacted(t *testing.T) {
	dir := testhome.OwnedDir(t)
	existing := filepath.Join(dir, "existing")
	require.NoError(t, os.WriteFile(existing, []byte("keep"), 0o600))
	target := filepath.Join(dir, "target")
	require.NoError(t, os.WriteFile(target, []byte("keep"), 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(target, link))
	dangling := filepath.Join(dir, "dangling")
	require.NoError(t, os.Symlink(filepath.Join(dir, "nowhere"), dangling))
	for name, path := range map[string]string{"existing": existing, "symlink": link, "dangling symlink": dangling} {
		n := newNode(t, goodResult(stamped(t, nil)))
		var stdout bytes.Buffer
		_, err := Launch(context.Background(), opts(n, path), &stdout)
		require.Error(t, err, name)
		require.Empty(t, stdout.String(), name)
		require.Zero(t, n.conns.Load(), name)
	}
	for _, p := range []string{existing, target} {
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		require.Equal(t, "keep", string(b))
	}
	_, err := os.Lstat(filepath.Join(dir, "nowhere"))
	require.True(t, os.IsNotExist(err))
	n := newNode(t)
	_, err = Launch(context.Background(), Options{SocketPath: n.path, Profile: "docker", User: "agent1", Argv: argv}, &bytes.Buffer{})
	require.Error(t, err)
	require.Zero(t, n.conns.Load())
}

// A peer that is not the node's uid is refused before a request is sent.
func TestLaunchRefusesAPeerThatIsNotTheNode(t *testing.T) {
	n := newNode(t, goodResult(stamped(t, nil)))
	o := opts(n, filepath.Join(testhome.OwnedDir(t), "receipt.json"))
	o.NodeUID = os.Getuid() + 1
	var stdout bytes.Buffer
	_, err := Launch(context.Background(), o, &stdout)
	require.ErrorContains(t, err, "not the node's")
	require.Empty(t, stdout.String())
	_, serr := os.Lstat(o.Outfile)
	require.True(t, os.IsNotExist(serr))
}

// The outfile's directory must be the caller's and writable by no one else:
// otherwise another user could swap the name between cleanup's check and its
// unlink. A shared directory is refused before the node is asked.
func TestOutfileInADirectoryOthersCanWriteIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777, 0o1777} {
		dir := filepath.Join(testhome.OwnedDir(t), "shared")
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, os.Chmod(dir, mode))
		n := newNode(t, goodResult(stamped(t, nil)))
		_, err := Launch(context.Background(), opts(n, filepath.Join(dir, "receipt.json")), &bytes.Buffer{})
		require.ErrorContains(t, err, "writable by no one else", "mode %o", mode)
		require.Zero(t, n.conns.Load(), "mode %o", mode)
		entries, _ := os.ReadDir(dir)
		require.Empty(t, entries, "mode %o", mode)
	}
}

// A write that fails leaves the directory open, so the refusal's cleanup
// still removes the partial file.
func TestFailedCommitIsStillDiscarded(t *testing.T) {
	path := filepath.Join(testhome.OwnedDir(t), "receipt.json")
	o, err := claimOutfile(path)
	require.NoError(t, err)
	require.NoError(t, o.f.Close())
	o.f, err = os.Open(os.DevNull) // read-only: every write fails
	require.NoError(t, err)
	require.Error(t, o.commit([]byte("receipt")))
	o.discard()
	_, err = os.Lstat(path)
	require.True(t, os.IsNotExist(err), "a failed commit left the outfile behind")
}

// discard removes the name only while it names the claimed inode, works
// after the file is closed (a failed write closes it), and leaves a file that
// replaced ours alone.
func TestDiscardRemovesOnlyTheClaimedInode(t *testing.T) {
	path := filepath.Join(testhome.OwnedDir(t), "receipt.json")
	o, err := claimOutfile(path)
	require.NoError(t, err)
	require.NoError(t, o.f.Close())
	o.discard()
	_, err = os.Lstat(path)
	require.True(t, os.IsNotExist(err), "a closed claimed file is still removed")

	o, err = claimOutfile(path)
	require.NoError(t, err)
	// Rename a second file over ours while ours is still open, so the two
	// inodes are distinct by construction.
	require.NoError(t, os.WriteFile(path+".2", []byte("someone else's"), 0o600))
	require.NoError(t, os.Rename(path+".2", path))
	o.discard()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "someone else's", string(b))
}

// Every answer that is not a receipt for this request is a refusal: no file,
// nothing on stdout, and an error naming why.
func TestLaunchRefusesAnyReceiptButThisOne(t *testing.T) {
	env := stamped(t, nil)
	bad := func(r nodeevidence.LaunchResult, mutate func(*nodeevidence.LaunchResult)) nodeevidence.LaunchResult {
		mutate(&r)
		return r
	}
	with := func(mutate func(*nodeevidence.LaunchBoundary, map[string]string)) nodeevidence.LaunchResult {
		return goodResult(stamped(t, mutate))
	}
	for name, res := range map[string]any{
		"refusal": nodeevidence.LaunchResult{Type: nodeevidence.MsgLaunchResult, LaunchID: launchID,
			Refusal: &nodeevidence.Refusal{Code: "uid-shared", Message: "agent uid has processes outside the unit"}},
		"refusal and receipt": bad(goodResult(env), func(r *nodeevidence.LaunchResult) { r.Refusal = &nodeevidence.Refusal{Code: "x"} }),
		"launch id mismatch":  bad(goodResult(env), func(r *nodeevidence.LaunchResult) { r.LaunchID = "1b4f8f2e-3c1a-4d6e-9f00-123456789abc" }),
		"gitoid of other bytes": bad(goodResult(env), func(r *nodeevidence.LaunchResult) {
			r.ReceiptGitoid = gitoid(append([]byte(" "), env...))
		}),
		"no receipt bytes":  bad(goodResult(env), func(r *nodeevidence.LaunchResult) { r.ReceiptDSSEB64 = "" }),
		"wrong type":        bad(goodResult(env), func(r *nodeevidence.LaunchResult) { r.Type = "launch.ended" }),
		"unstamped receipt": goodResult(receipt(t, nil, nil)),
		"another session key": with(func(_ *nodeevidence.LaunchBoundary, s map[string]string) {
			s[nodeevidence.SubjectSessionKey] = strings.Repeat("7", 64)
		}),
		"third subject": with(func(_ *nodeevidence.LaunchBoundary, s map[string]string) { s["extra"] = strings.Repeat("8", 64) }),
		"another user's unit": with(func(p *nodeevidence.LaunchBoundary, _ map[string]string) {
			p.Profile.Unit = "cilock-agent@agent2.service"
		}),
		"another command": with(func(p *nodeevidence.LaunchBoundary, _ map[string]string) {
			p.Agent.ArgvSHA256 = strings.Repeat("9", 64)
		}),
		"already ended": with(func(p *nodeevidence.LaunchBoundary, _ map[string]string) {
			e := p.Launch.StartedAt
			p.Launch.EndedAt = &e
		}),
		"unknown field": map[string]any{"type": "launch.result", "launch_id": launchID, "receipt_gitoid": gitoid(env),
			"receipt_dsse_b64": base64.StdEncoding.EncodeToString(env), "extra": 1},
		"payload altered, gitoid recomputed": goodResult(tampered(t, env)),
		"signed by another key": bad(goodResult(env), func(r *nodeevidence.LaunchResult) {
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			r.NodeKeySPKIDERB64, _ = spki(other)
		}),
		"no node key": bad(goodResult(env), func(r *nodeevidence.LaunchResult) { r.NodeKeySPKIDERB64 = "" }),
	} {
		n := newNode(t, res)
		out := filepath.Join(testhome.OwnedDir(t), "receipt.json")
		var stdout bytes.Buffer
		_, err := Launch(context.Background(), opts(n, out), &stdout)
		require.Error(t, err, name)
		require.Empty(t, stdout.String(), name)
		_, serr := os.Lstat(out)
		require.True(t, os.IsNotExist(serr), name)
	}
}
