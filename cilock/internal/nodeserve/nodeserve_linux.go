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

package nodeserve

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodelaunch"
	"github.com/aflock-ai/rookery/cilock/internal/nodeleaf"
	"github.com/aflock-ai/rookery/cilock/internal/nodereadback"
	"github.com/aflock-ai/rookery/cilock/internal/nodereceipt"
	"github.com/aflock-ai/rookery/cilock/internal/noderenew"
	"github.com/aflock-ai/rookery/cilock/internal/nodesign"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"golang.org/x/sys/unix"
)

// Preflight refuses, before the TPM or the bus is opened, a node
// that could not issue one receipt: no https platform, no enrolled key, or
// an enrollment the platform never registered into a tenant.
func Preflight(platformURL, stateDir string) (*nodeenroll.State, error) {
	if platformURL == "" {
		return nil, errors.New("--platform-url is required: receipts are uploaded to the platform the node registered with")
	}
	if !strings.HasPrefix(platformURL, "https://") {
		return nil, fmt.Errorf("platform URL %q: want https", platformURL)
	}
	st, err := nodeenroll.LoadState(stateDir)
	if err != nil {
		return nil, err
	}
	switch {
	case st == nil:
		return nil, fmt.Errorf("no node key in %s: run cilock node enroll first", stateDir)
	case st.RegistrationGitoid == "":
		return nil, errors.New("the node key has no registration: cilock node enroll did not complete")
	case st.TenantID == "":
		return nil, errors.New("the node registration names no tenant")
	}
	return st, nil
}

// Build opens the TPM, loads the node key, resolves the platform
// TSA and connects to systemd. closeAll releases all of it. The node key it
// returns signs only the node's own proofs (a compute workspace's grant
// poll); it is usable until closeAll.
//
// agent is the node's one agent principal: receipts name it, the launch's
// sign.sock signs collections as it, and Build enables its renewal with the
// node key. The caller stops agent.RenewLoop before closeAll.
func Build(device, platformURL string, st *nodeenroll.State, agent *NodeAgent) (*nodelaunch.Server, crypto.Signer, func(), error) {
	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	fail := func(err error) (*nodelaunch.Server, crypto.Signer, func(), error) {
		closeAll()
		return nil, nil, nil, err
	}
	host, err := HostVersions(func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).Output() // #nosec G204 -- fixed argv
	})
	if err != nil {
		return fail(err)
	}
	tpm, err := nodetpm.OpenDevice(device)
	if err != nil {
		return fail(err)
	}
	closers = append(closers, func() { _ = tpm.Close() })
	srk, err := nodetpm.CreateSRK(tpm)
	if err != nil {
		return fail(err)
	}
	closers = append(closers, func() { nodetpm.Flush(tpm, srk) })
	key, err := nodetpm.Load(tpm, srk, &st.Key)
	if err != nil {
		return fail(fmt.Errorf("loading the node key: %w", err))
	}
	closers = append(closers, func() { nodetpm.Flush(tpm, key) })
	cs, err := nodesign.NewCryptoSigner(tpm, key)
	if err != nil {
		return fail(err)
	}
	// The node renews its agent principal with the same registered key
	// (node-principal-renewal.md section 9); a node whose node.json records
	// no registration id cannot, and RenewLoop says so.
	agent.EnableRenewal(Renewal{Renewer: &noderenew.Renewer{BaseURL: platformURL}, NodeKey: cs, RegistrationID: st.RegistrationID})
	disc, err := config.Discover(platformURL)
	if err != nil {
		return fail(fmt.Errorf("platform discovery: %w", err))
	}
	tsa, err := nodesign.PlatformTimestamper(disc.TSAURL)
	if err != nil {
		return fail(err)
	}
	if disc.Signing == nil || disc.Signing.FulcioURL == "" || disc.ArchivistaURL == "" {
		return fail(errors.New("platform discovery names no Fulcio or Archivista, so the node cannot sign or store a collection"))
	}
	units, closeBus, err := nodelaunch.Connect()
	if err != nil {
		return fail(fmt.Errorf("systemd: %w", err))
	}
	closers = append(closers, func() { _ = closeBus() })
	receipts := &nodelaunch.Receipts{Host: host, Signer: nodesign.DSSESigner{CS: cs}, TSA: tsa,
		Upload: receiptUpload(platformURL, st.TenantID), SameUID: nodereadback.SameUIDOutsideUnit, Principal: agent.Principal}
	identity, err := wireSPIFFE(receipts, platformURL, disc.Signing.FulcioURL, cs, st)
	if err != nil {
		return fail(err)
	}
	// The launch's sign.sock signs as the same principal its receipt names,
	// through Fulcio, the platform TSA and Archivista (alps2-node-signer.md 5.2).
	signer := &nodelaunch.SignerDoor{
		SocketPath: func(user string) string { return fmt.Sprintf(nodeevidence.SignerSocketPathFormat, user) },
		Backend: &nodesigner.Pipeline{Exchange: agent.Exchange, Invalidate: agent.Invalidate, Leaf: nodesigner.FulcioLeaf(disc.Signing.FulcioURL),
			TSA: tsa, Upload: nodesigner.ArchivistaUpload(disc.ArchivistaURL)},
		MaxStatementBytes: options.DefaultMaxAttestationBytes,
	}
	der, err := x509.MarshalPKIXPublicKey(cs.Public())
	if err != nil {
		return fail(err)
	}
	keySum := sha256.Sum256(der)
	return &nodelaunch.Server{
		Status: nodeevidence.NodeStatus{PID: os.Getpid(), StartedAt: time.Now().UTC(), PlatformURL: platformURL,
			TSAURL: disc.TSAURL, NodeKeySHA256: hex.EncodeToString(keySum[:])},
		ProcView:  nodereadback.ProcView,
		Units:     units,
		Handshake: nodelaunch.CtlHandshake{SocketPath: nodectl.SocketPath, OnHello: receipts.OnHello, Timeout: 2 * time.Minute},
		ReadFile:  os.ReadFile,
		LookupUID: lookupUID,
		NewID:     newLaunchID,
		Signer:    signer,
		Identity:  identity,
	}, cs, closeAll, nil
}

// HostVersions is the receipt's host block: the kernel release, and the
// first line systemctl and pkaction print for --version. A probe that fails
// refuses; an empty version is never recorded.
func HostVersions(run func(name string, args ...string) ([]byte, error)) (nodeevidence.Host, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return nodeevidence.Host{}, err
	}
	first := func(bin string) (string, error) {
		out, err := run(bin, "--version")
		line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		if err != nil || line == "" {
			return "", fmt.Errorf("%s --version: %v", bin, err)
		}
		return line, nil
	}
	systemd, err := first("systemctl")
	if err != nil {
		return nodeevidence.Host{}, err
	}
	polkit, err := first("pkaction")
	if err != nil {
		return nodeevidence.Host{}, err
	}
	return nodeevidence.Host{Kernel: unix.ByteSliceToString(uts.Release[:]), Systemd: systemd, Polkit: polkit}, nil
}

// Listen binds the launch socket, owner-only: the node launches for whoever
// can connect, and no launch-group design exists, so it fails closed. Only
// the uid serving it and root can ask for a launch.
func Listen(path string) (*net.UnixListener, error) { return ListenUnixAt(path, 0o600) }

// beforePublish runs after the socket is bound and restricted, before it
// appears at its path; a test uses it to observe that window.
var beforePublish = func(string) {}

// ListenUnixAt binds a Unix socket that is never reachable at a wider mode
// than perm. It binds inside a fresh 0700 directory beside path, where no
// other uid can reach it whatever the umask, sets perm there, and only then
// renames it to path. The rename is atomic, replaces a stale socket, and
// keeps the inode, so a client connecting to path reaches only a socket that
// already has perm. Binding at path and narrowing it afterwards leaves a
// window in which another uid can queue a connection that outlives the
// chmod.
func ListenUnixAt(path string, perm os.FileMode) (*net.UnixListener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- the socket's own mode guards it
		return nil, err
	}
	stage, err := os.MkdirTemp(dir, ".bind-") // 0700
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	staged := filepath.Join(stage, "sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: staged, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false) // the path it was bound at will not exist; the caller owns path
	fail := func(err error) (*net.UnixListener, error) { _ = ln.Close(); return nil, err }
	if err := os.Chmod(staged, perm); err != nil {
		return fail(err)
	}
	beforePublish(path)
	if err := os.Rename(staged, path); err != nil {
		return fail(err)
	}
	return ln, nil
}

func lookupUID(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

// newLaunchID is a random lowercase RFC 4122 version 4 UUID.
func newLaunchID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// receiptUpload stores a signed receipt with the platform for the tenant.
func receiptUpload(platformURL, tenantID string) func(context.Context, []byte) (string, error) {
	hc := &http.Client{Timeout: time.Minute}
	return func(ctx context.Context, env []byte) (string, error) {
		return nodereceipt.Upload(ctx, hc, platformURL, tenantID, env)
	}
}

// wireSPIFFE gives receipts the node leaf's signer when the node uses node
// SPIFFE (EnvNodeSPIFFE) and answers the pre-start check that refuses a launch
// without one; both stay nil otherwise.
func wireSPIFFE(r *nodelaunch.Receipts, platformURL, fulcioURL string, node crypto.Signer, st *nodeenroll.State) (func(context.Context) error, error) {
	leaf, identity, err := SPIFFEWiring(os.Getenv, &nodeleaf.Source{BaseURL: platformURL, FulcioURL: fulcioURL,
		Node: node, Tenant: st.TenantID, RegistrationID: st.RegistrationID})
	if err != nil {
		return nil, err
	}
	r.Leaf = leaf
	return identity, nil
}
