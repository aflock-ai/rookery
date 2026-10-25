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

package nodelaunch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/esobserver"
	"github.com/aflock-ai/rookery/cilock/internal/nodereceipt"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// unixNet is the network of every socket the node listens on.
const unixNet = "unix"

// reportDrain bounds the wait for the observer's report once the box has
// ended. The observer exits with the box, so its connection closes at once;
// a report still open past this is not a report of the run.
const reportDrain = 10 * time.Second

// ObserverDoor serves a Mac box's report.sock (macos-es-observer.md section
// 13.3, 5e part 2). The box's first process is the ES observer, which
// connects back to report.sock and spawns the shim only after the node's
// go byte (nodeunit.BoxPlistTemplate), so the node listens before it starts
// the box and serves the observer, on the job's pid, before the shim's
// handshake. When the box ends, the node closes the launch with the
// launch-privilege statement built from that report, signed under the node
// key beside the receipt. Linux sets none.
type ObserverDoor struct {
	// SocketPath is user's report.sock; nil is nodeunit.DarwinReportSocket.
	SocketPath func(user string) string
	// Serve is esobserver.Serve; nil runs it. Tests run a fake observer.
	Serve func(ln *net.UnixListener, jobPID int) (esobserver.Observation, error)
	// Close signs and uploads the statement that closes a launch and
	// returns its gitoid: Receipts.Privilege.
	Close func(ctx context.Context, l Launch, lp nodeevidence.LaunchPrivilege) (string, error)
	// Drain bounds the wait for the report after the box ends; 0 is reportDrain.
	Drain time.Duration
}

// observation is one launch's report.sock and, once served, the report.
type observation struct {
	ln      *net.UnixListener
	report  chan esobserver.Observation // one value, from serve
	started bool
}

// listen opens user's report.sock before the box starts. The agent's box
// directory (0750, the agent's group) decides who can reach it, as for
// ctl.sock; Serve admits only the job's pid.
func (d *ObserverDoor) listen(user string) (*observation, error) {
	path := nodeunit.DarwinReportSocket(user)
	if d.SocketPath != nil {
		path = d.SocketPath(user)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("report socket: %w", err)
	}
	ln, err := net.ListenUnix(unixNet, &net.UnixAddr{Name: path, Net: unixNet})
	if err != nil {
		return nil, fmt.Errorf("report socket: %w", err)
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o666); err != nil { // #nosec G302 -- guarded by the 0750 box directory
		_ = ln.Close()
		return nil, fmt.Errorf("report socket: %w", err)
	}
	return &observation{ln: ln, report: make(chan esobserver.Observation, 1)}, nil
}

// serve runs the observer's side on jobPID until its report ends. The
// listener closes as soon as Serve returns, so nothing else connects.
func (d *ObserverDoor) serve(o *observation, jobPID int) {
	serve := d.Serve
	if serve == nil {
		serve = esobserver.Serve
	}
	o.started = true
	go func() {
		obs, err := serve(o.ln, jobPID)
		_ = o.ln.Close()
		if err != nil {
			obs = esobserver.Observation{Report: esobserver.Report{V: 1, Status: esobserver.StatusUnavailable, Reason: err.Error()}}
		}
		o.report <- obs
	}()
}

// abandon closes report.sock of a launch that failed: a Serve waiting to
// accept returns, and one already serving ends with the box the caller kills.
func (o *observation) abandon() {
	if o != nil {
		_ = o.ln.Close()
	}
}

// close builds and uploads the statement that ends l. A report that has not
// ended within Drain of the box's end closes the launch failed: never a
// cleaner statement than the node saw.
func (d *ObserverDoor) close(ctx context.Context, l Launch) (string, error) {
	o := l.observer
	if o == nil || !o.started || l.receipt == nil || l.receipt.gitoid == "" {
		return "", errors.New("the launch has no served observer and receipt to close")
	}
	drain := d.Drain
	if drain <= 0 {
		drain = reportDrain
	}
	var obs esobserver.Observation
	select {
	case obs = <-o.report:
	case <-time.After(drain):
		o.abandon()
		obs = esobserver.Observation{Report: esobserver.Report{V: 1, Status: esobserver.StatusFailed,
			Reason: fmt.Sprintf("the observer's report did not end within %s of the box", drain)}}
	}
	if d.Close == nil {
		return "", errors.New("the node is not configured to close launches")
	}
	return d.Close(ctx, l, esobserver.Statement(obs, l.ID, l.receipt.gitoid))
}

// Privilege is ObserverDoor.Close: lp as a launch-privilege statement with
// the receipt's session-key and node-key subjects, signed under the node key
// with the TSA's stamp, as the receipt was, and uploaded. A statement that
// fails B5 is still signed: that is the answer.
func (r *Receipts) Privilege(ctx context.Context, l Launch, lp nodeevidence.LaunchPrivilege) (string, error) {
	if l.receipt == nil || l.receipt.sessionKey == nil || r.Signer == nil || r.Upload == nil {
		return "", errors.New("launch-privilege: no receipt to close, or no signer and upload")
	}
	pub, _, err := signerKey(r.Signer)
	if err != nil {
		return "", err
	}
	stmt, err := nodereceipt.PrivilegeStatement(lp, &l.receipt.sessionKey.PublicKey, pub)
	if err != nil {
		return "", err
	}
	env, err := nodereceipt.Sign(ctx, stmt, r.Signer, r.TSA)
	if err != nil {
		return "", err
	}
	gitoid, err := r.Upload(ctx, env)
	if err != nil {
		return "", err
	}
	if want := nodereceipt.Gitoid(env); gitoid != want {
		return "", fmt.Errorf("upload answered gitoid %q, the signed bytes are %s", gitoid, want)
	}
	return gitoid, nil
}
