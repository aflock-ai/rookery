// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

// jade:ring local

//go:build unix

package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/catalog"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const (
	nodeTestLaunch  = "0b7d4f8e-1c2a-4e5f-9a8b-7c6d5e4f3a2b"
	nodeTestReceipt = "1111111111111111111111111111111111111111111111111111111111111111"
)

// nodeTestBackend signs with a local key, as the node's backend would after
// its Fulcio leaf, and keeps what it returned so a test can compare bytes.
type nodeTestBackend struct {
	mu       sync.Mutex // the server's goroutine writes, the test reads
	signer   cryptoutil.Signer
	refusal  *nodeevidence.Refusal
	payloads [][]byte
	envelope []byte
	gitoid   string
}

func (b *nodeTestBackend) Sign(_ context.Context, _ nodesigner.Launch, payloadType string, payload []byte) ([]byte, string, *nodeevidence.Refusal) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.payloads = append(b.payloads, payload)
	if b.refusal != nil {
		return nil, "", b.refusal
	}
	env, err := dsse.Sign(payloadType, bytes.NewReader(payload), dsse.SignWithSigners(b.signer))
	if err != nil {
		return nil, "", &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerIdentity}
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, "", &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerIdentity}
	}
	sum := sha256.Sum256(raw)
	b.envelope, b.gitoid = raw, hex.EncodeToString(sum[:])
	return raw, b.gitoid, nil
}

// requests is how many statements reached the backend.
func (b *nodeTestBackend) requests() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.payloads)
}

func nodeTestSigner(t *testing.T) cryptoutil.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := cryptoutil.NewSigner(key, cryptoutil.SignWithHash(crypto.SHA256))
	require.NoError(t, err)
	return signer
}

// nodeLaunch serves sign.sock for one launch, the way the node does after its
// peer checks, and sets the environment the shim gives the agent. accept
// bounds how many connections it answers before it closes the listener; zero
// is unbounded.
func nodeLaunch(t *testing.T, backend nodesigner.Backend, accept int) (collectionDir string) {
	t.Helper()
	socket := testhome.SocketPath(t, "sign.sock")
	ln, err := net.Listen("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	srv := &nodesigner.Server{
		Launch:            nodesigner.Launch{ID: nodeTestLaunch, ReceiptGitoid: nodeTestReceipt, Principal: "spiffe://td/tenant/t/agent/a"},
		Backend:           backend,
		MaxStatementBytes: 4 << 20,
	}
	go func() {
		for n := 0; accept == 0 || n < accept; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = srv.Serve(context.Background(), conn)
			_ = conn.Close()
		}
		_ = ln.Close()
	}()
	collectionDir = t.TempDir()
	t.Setenv(experimentalNodeEnv, "1")
	t.Setenv(nodeevidence.SignerSocketEnv, socket)
	t.Setenv(collectionDirEnv, collectionDir)
	t.Setenv(launchIDEnv, nodeTestLaunch)
	return collectionDir
}

func nodeRunOptions(t *testing.T) options.RunOptions {
	t.Helper()
	ro, _, _ := inventoryRunFixture(t)
	ro.OutFilePath = ""
	return ro
}

func requireEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries, "nothing may be written as signed")
}

func TestNodeSignedRunWritesTheNodesEnvelope(t *testing.T) {
	backend := &nodeTestBackend{signer: nodeTestSigner(t)}
	dir := nodeLaunch(t, backend, 0)
	ro := nodeRunOptions(t)
	// An operator's launch-receipt subject is replaced by the node's own.
	ro.Subjects = []string{nodeevidence.SubjectLaunchReceipt + "=sha256:" + strings.Repeat("ab", 32)}
	ns, err := openNodeSigner(&cobra.Command{}, &ro)
	require.NoError(t, err)
	require.NotNil(t, ns)
	require.True(t, ro.Offline, "the node reaches the platform; this run does not")

	_, _, err = inventoryCapture(t, func() error {
		return runRunWith(t.Context(), ro, []string{"sh", "-c", "printf output > product"}, nil, nil, ns)
	})
	require.NoError(t, err)
	require.Equal(t, 1, backend.requests(), "one collection, one request")
	backend.mu.Lock()
	defer backend.mu.Unlock()

	written, err := os.ReadFile(filepath.Join(dir, backend.gitoid+".json"))
	require.NoError(t, err)
	require.Equal(t, backend.envelope, written, "the node's bytes are written unchanged")

	var st intoto.Statement
	require.NoError(t, json.Unmarshal(backend.payloads[0], &st))
	require.Contains(t, []string{attestation.CollectionType, attestation.CollectionTypeV02}, st.PredicateType)
	require.Equal(t, nodeevidence.SubjectLaunchReceipt, st.Subject[0].Name, "the receipt subject leads")
	require.Equal(t, map[string]string{nodeevidence.LaunchReceiptDigest: nodeTestReceipt}, st.Subject[0].Digest)
}

// A product inventory the compact profile detaches goes through the node as
// its own statement, naming the same receipt as the collection.
func TestNodeSignsADetachedInventoryBoundToTheReceipt(t *testing.T) {
	inventoryProfile(t, "compact", "0")
	backend := &nodeTestBackend{signer: nodeTestSigner(t)}
	dir := nodeLaunch(t, backend, 0)
	ro := nodeRunOptions(t)
	ns, err := openNodeSigner(&cobra.Command{}, &ro)
	require.NoError(t, err)
	_, _, err = inventoryCapture(t, func() error {
		return runRunWith(t.Context(), ro, []string{"sh", "-c", "printf output > product"}, nil, nil, ns)
	})
	require.NoError(t, err)
	backend.mu.Lock()
	defer backend.mu.Unlock()
	types := map[string]bool{}
	for _, payload := range backend.payloads {
		var st intoto.Statement
		require.NoError(t, json.Unmarshal(payload, &st))
		types[st.PredicateType] = true
		require.Equal(t, nodeevidence.SubjectLaunchReceipt, st.Subject[0].Name, "%s leads with the receipt", st.PredicateType)
	}
	require.True(t, types[fileinventory.Type], "the inventory was detached and signed: %v", types)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, len(backend.payloads), "every signed statement is written")
}

func TestNodeRefusalWritesNothing(t *testing.T) {
	backend := &nodeTestBackend{refusal: &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerUpload}}
	dir := nodeLaunch(t, backend, 0)
	ro := nodeRunOptions(t)
	ns, err := openNodeSigner(&cobra.Command{}, &ro)
	require.NoError(t, err)
	_, _, err = inventoryCapture(t, func() error {
		return runRunWith(t.Context(), ro, []string{"true"}, nil, nil, ns)
	})
	require.ErrorContains(t, err, nodeevidence.RefuseSignerUpload)
	requireEmptyDir(t, dir)
}

// A throttled node names its wait in retry_after_seconds; the client's
// cilockd-refusal: line carries it as retry_after, the instant to wait until,
// instead of the catalog's own wait or null (#16565). The node's message
// rides in detail.node, so the line stays one parseable JSON object.
func TestNodeThrottleCarriesTheNodesWait(t *testing.T) {
	backend := &nodeTestBackend{refusal: &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerThrottled,
		Message: "the platform is rate-limiting this node's credential exchanges", RetryAfterSeconds: 41}}
	nodeLaunch(t, backend, 0)
	ro := nodeRunOptions(t)
	ns, err := openNodeSigner(&cobra.Command{}, &ro)
	require.NoError(t, err)
	product, err := cryptoutil.NewDigestSet(map[string]string{"sha256": strings.Repeat("ab", 32)})
	require.NoError(t, err)
	stmt := nodeStatement(t, attestation.CollectionType, []byte(`{}`), map[string]cryptoutil.DigestSet{"file:out": product})
	before := time.Now()
	_, err = ns.sign(intoto.PayloadType, stmt)
	require.Error(t, err)
	var obj map[string]any
	for line := range strings.SplitSeq(err.Error(), "\n") {
		if m, ok := catalog.ParseLine(line); ok {
			obj = m
		}
	}
	require.NotNil(t, obj, "no cilockd-refusal: line in %q", err.Error())
	require.Equal(t, nodeevidence.RefuseSignerThrottled, obj["code"])
	detail, _ := obj["detail"].(map[string]any)
	require.Equal(t, "the platform is rate-limiting this node's credential exchanges", detail["node"])
	raw, _ := obj["retry_after"].(string)
	at, perr := time.Parse(time.RFC3339, raw)
	require.NoError(t, perr, "retry_after %v", obj["retry_after"])
	earliest := before.Add(41 * time.Second) // untruncated: a round-down of retry_after would land before it
	require.False(t, at.Before(earliest), "retry_after %s is earlier than the node's wait", raw)
	require.False(t, at.After(earliest.Add(5*time.Second)), "retry_after %s is not the node's wait", raw)
}

// The socket answers sign.info, then the node goes away while the command
// runs: the command ran, the run fails, and nothing claims a signature.
func TestNodeSocketDyingAfterTheCommandWritesNothing(t *testing.T) {
	backend := &nodeTestBackend{signer: nodeTestSigner(t)}
	dir := nodeLaunch(t, backend, 1)
	ro := nodeRunOptions(t)
	ns, err := openNodeSigner(&cobra.Command{}, &ro)
	require.NoError(t, err)
	marker := filepath.Join(t.TempDir(), "ran")
	_, _, err = inventoryCapture(t, func() error {
		return runRunWith(t.Context(), ro, []string{"sh", "-c", `touch "$0"`, marker}, nil, nil, ns)
	})
	require.ErrorContains(t, err, nodeevidence.RefuseSignerUnreachable)
	require.FileExists(t, marker)
	require.Zero(t, backend.requests())
	requireEmptyDir(t, dir)
}

// executeRefusal runs a real `cilock run` or `cilock attest` whose wrapped
// command would leave a marker, and returns its error with the marker absent.
func executeRefusal(t *testing.T, newCmd func() *cobra.Command, args ...string) error {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "ran")
	cmd := newCmd()
	args = append(args, "--step", "s")
	if cmd.Use == "run [cmd]" {
		args = append(args, "--", "sh", "-c", `touch "$0"`, marker)
	}
	cmd.SetArgs(args)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	require.Error(t, err)
	require.NoFileExists(t, marker, "the refusal comes before the wrapped command")
	return err
}

func TestNodeSocketWithTheGateOffRefuses(t *testing.T) {
	for _, newCmd := range []func() *cobra.Command{RunCmd, AttestCmd} {
		t.Setenv(nodeevidence.SignerSocketEnv, "/run/cilock-launch/a/sign.sock")
		t.Setenv(experimentalNodeEnv, "")
		err := executeRefusal(t, newCmd)
		require.ErrorContains(t, err, nodeevidence.RefuseSignerDisabled)
	}
}

func TestNodeSocketUnreachableRefusesBeforeTheCommand(t *testing.T) {
	for _, newCmd := range []func() *cobra.Command{RunCmd, AttestCmd} {
		t.Setenv(experimentalNodeEnv, "1")
		t.Setenv(nodeevidence.SignerSocketEnv, testhome.SocketPath(t, "nobody.sock"))
		t.Setenv(collectionDirEnv, t.TempDir())
		t.Setenv(launchIDEnv, nodeTestLaunch)
		err := executeRefusal(t, newCmd)
		require.ErrorContains(t, err, nodeevidence.RefuseSignerUnreachable)
	}
}

// The launch comes from the shim's CILOCK_LAUNCH_ID, never from whatever the
// socket says it serves: without one the run refuses before asking (#14746).
// An explicitly empty socket variable is set, so it routes and refuses too.
func TestNodeSocketWithoutALaunchIDRefuses(t *testing.T) {
	backend := &nodeTestBackend{signer: nodeTestSigner(t)}
	nodeLaunch(t, backend, 0)
	t.Setenv(launchIDEnv, "")
	ro := nodeRunOptions(t)
	_, err := openNodeSigner(&cobra.Command{}, &ro)
	require.ErrorContains(t, err, launchIDEnv+" is empty")
	require.Zero(t, backend.requests())

	t.Setenv(launchIDEnv, nodeTestLaunch)
	t.Setenv(nodeevidence.SignerSocketEnv, "")
	_, err = openNodeSigner(&cobra.Command{}, &ro)
	require.ErrorContains(t, err, nodeevidence.RefuseSignerUnreachable)
}

func TestNodeSocketRefusesEveryOtherSignerStoreAndExport(t *testing.T) {
	for _, tc := range []struct {
		refused string
		args    []string
	}{
		{"--signer-file-key-path", []string{"--signer-file-key-path", "/tmp/key.pem"}},
		{"--signer-fulcio-url", []string{"--signer-fulcio-url", "https://fulcio.example"}},
		{"--countersign", []string{"--countersign"}},
		{"--timestamp-servers", []string{"--timestamp-servers", "https://tsa.example"}},
		{"--enable-archivista", []string{"--enable-archivista"}},
		{"--enable-archivista", []string{"--enable-archivista=false"}},
		{"--archivista-server", []string{"--archivista-server", "https://archivista.example"}},
		{"--outfile", []string{"--outfile", "/tmp/out.json"}},
		{"--attestor-slsa-export", []string{"--attestor-slsa-export"}},
	} {
		backend := &nodeTestBackend{signer: nodeTestSigner(t)}
		nodeLaunch(t, backend, 0)
		err := executeRefusal(t, RunCmd, tc.args...)
		require.ErrorContains(t, err, "refusing "+tc.refused, "args %v", tc.args)
		require.Zero(t, backend.requests())
	}
}

// With CILOCK_NODE_SIGN_SOCKET unset, nothing about a run changes, whatever
// the gate says.
func TestNoNodeSocketLeavesTheRunUntouched(t *testing.T) {
	for _, gate := range []string{"", "1"} {
		t.Setenv(experimentalNodeEnv, gate)
		t.Setenv(nodeevidence.SignerSocketEnv, "")
		require.NoError(t, os.Unsetenv(nodeevidence.SignerSocketEnv))
		ro := nodeRunOptions(t)
		before := ro
		ns, err := openNodeSigner(&cobra.Command{}, &ro)
		require.NoError(t, err)
		require.Nil(t, ns)
		require.Equal(t, before, ro)
	}
}

func TestNodeSignInfoForAnotherLaunchRefuses(t *testing.T) {
	nodeLaunch(t, &nodeTestBackend{signer: nodeTestSigner(t)}, 0)
	t.Setenv(launchIDEnv, "ffffffff-1c2a-4e5f-9a8b-7c6d5e4f3a2b")
	ro := nodeRunOptions(t)
	_, err := openNodeSigner(&cobra.Command{}, &ro)
	require.ErrorContains(t, err, "serves launch")
}

// nodeStatement frames predicate under the launch receipt the way the run
// does: a collection with a product subject, or a companion with its own.
func nodeStatement(t *testing.T, predicateType string, predicate []byte, subjects map[string]cryptoutil.DigestSet) []byte {
	t.Helper()
	receipt, err := cryptoutil.NewDigestSet(map[string]string{nodeevidence.LaunchReceiptDigest: nodeTestReceipt})
	require.NoError(t, err)
	subjects[nodeevidence.SubjectLaunchReceipt] = receipt
	st, err := intoto.NewStatementV1WithLeadingSubjects(predicateType, predicate, subjects, []string{nodeevidence.SubjectLaunchReceipt})
	require.NoError(t, err)
	b, err := json.Marshal(&st)
	require.NoError(t, err)
	return b
}

// The vulnhash build node's failure: a 256-package Debian extract detaches a
// product inventory of about 40k files, over the 4 MiB collection cap. The
// node holds a companion to its own kind's ceiling, so it signs.
func TestNodeSignsAnInventoryCompanionOverTheCollectionCap(t *testing.T) {
	backend := &nodeTestBackend{signer: nodeTestSigner(t)}
	dir := nodeLaunch(t, backend, 0)
	ro := nodeRunOptions(t)
	ns, err := openNodeSigner(&cobra.Command{}, &ro)
	require.NoError(t, err)

	entries := make([]fileinventory.Entry, 40000)
	for i := range entries {
		sum := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		entries[i] = fileinventory.Entry{Path: "usr/share/doc/package-" + strings.Repeat("x", 8) + "/" + hex.EncodeToString(sum[:8]) + "-" + string(rune('a'+i%26)) + ".gz", FileDigest: hex.EncodeToString(sum[:])}
		entries[i].Path += "/" + strconv.Itoa(i)
	}
	_, body, err := fileinventory.Encode("product", "walk", entries)
	require.NoError(t, err)
	companion := attestation.NewInventoryCompanion("product", body)
	predicate, err := json.Marshal(companion)
	require.NoError(t, err)
	stmt := nodeStatement(t, fileinventory.Type, predicate, companion.(attestation.Subjecter).Subjects())
	require.Greater(t, len(stmt), ns.info.MaxStatementBytes, "the fixture must exceed the collection cap")

	env, err := ns.sign(intoto.PayloadType, stmt)
	require.NoError(t, err)
	require.Equal(t, stmt, env.Payload)
	require.FileExists(t, filepath.Join(dir, backend.gitoid+".json"))
}

// A collection over the cap is refused by the node by name, with the size and
// the limit, never a broken pipe read as an unreachable signer.
func TestNodeRefusesAnOversizeCollectionByName(t *testing.T) {
	backend := &nodeTestBackend{signer: nodeTestSigner(t)}
	dir := nodeLaunch(t, backend, 0)
	ro := nodeRunOptions(t)
	ns, err := openNodeSigner(&cobra.Command{}, &ro)
	require.NoError(t, err)

	predicate, err := json.Marshal(map[string]string{"pad": strings.Repeat("a", 6<<20)})
	require.NoError(t, err)
	stmt := nodeStatement(t, attestation.CollectionType, predicate,
		map[string]cryptoutil.DigestSet{"product": {cryptoutil.DigestValue{Hash: crypto.SHA256}: strings.Repeat("ab", 32)}})

	_, err = ns.sign(intoto.PayloadType, stmt)
	require.Error(t, err)
	require.ErrorContains(t, err, nodeevidence.RefuseSignerOversize)
	require.NotContains(t, err.Error(), nodeevidence.RefuseSignerUnreachable)
	require.ErrorContains(t, err, strconv.Itoa(len(stmt)), "the size is named")
	require.ErrorContains(t, err, strconv.Itoa(4<<20), "the limit is named")
	require.Zero(t, backend.requests())
	requireEmptyDir(t, dir)
}
