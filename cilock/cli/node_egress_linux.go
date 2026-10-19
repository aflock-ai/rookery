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

package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeegress"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/spf13/cobra"
)

// nodeEgressProxyCmd is cilock-egress@<instance>.service's ExecStart
// (docs/design/planned/alps2-egress-profile.md §2.2): the CONNECT proxy on the
// listener systemd bound inside the agent's network namespace, and the
// control socket the node reads it through.
func nodeEgressProxyCmd() *cobra.Command {
	var instance string
	cmd := &cobra.Command{
		Use:    "egress-proxy",
		Short:  "Run one launch's egress proxy (started by cilock-egress@<instance>.service only)",
		Args:   cobra.NoArgs,
		Hidden: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, os.Interrupt)
			defer stop()
			return runEgressProxy(ctx, instance)
		},
	}
	cmd.Flags().StringVar(&instance, "instance", "", "agent instance name (the unit's %i)")
	_ = cmd.MarkFlagRequired("instance")
	return cmd
}

func runEgressProxy(ctx context.Context, instance string) error {
	if _, err := nodeunit.UnitName(instance); err != nil {
		return err
	}
	ln, inode, err := nodeegress.SystemdListener(os.Getenv, os.Getpid(), 3, nodeunit.EgressListen)
	if err != nil {
		return err
	}
	for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		_ = os.Unsetenv(k)
	}
	allow, err := readAllowlist(nodeegress.AllowlistPath(instance))
	if err != nil {
		return err
	}
	exe, err := fileSHA256("/proc/self/exe")
	if err != nil {
		return err
	}
	node, err := user.Lookup(nodeunit.NodeUser)
	if err != nil {
		return fmt.Errorf("egress proxy: the node account: %w", err)
	}
	nodeUID, err := strconv.Atoi(node.Uid)
	if err != nil {
		return err
	}
	p, err := nodeegress.New(nodeegress.Config{Allowlist: allow, ListenerInode: inode, Resolver: net.DefaultResolver,
		Dial: (&net.Dialer{}).DialContext, Log: slog.New(slog.NewTextHandler(os.Stderr, nil))})
	if err != nil {
		return err
	}
	ctlPath := nodeegress.CtlSocketPath(instance)
	_ = os.Remove(ctlPath) // RuntimeDirectory= is fresh per start; a stale socket here is never ours to keep
	ctlLn, err := net.Listen("unix", ctlPath)
	if err != nil {
		return err
	}
	// 0660: the node reaches it through the cilock-egress group; SO_PEERCRED
	// still decides who is answered.
	if err := os.Chmod(ctlPath, 0o660); err != nil { // #nosec G302 -- group access is the design, the peer uid is checked
		_ = ctlLn.Close()
		return err
	}
	ctl := &nodeegress.Ctl{Proxy: p, NodeUID: nodeUID, PeerUID: nodeegress.PeerUID, Status: nodeegress.Status{
		PID: os.Getpid(), UID: os.Getuid(), ExeSHA256: exe, AllowlistSHA256: nodeevidence.AllowlistSHA256(allow), ListenerInode: inode}}
	ctlDone := make(chan error, 1)
	go func() { ctlDone <- ctl.Serve(ctlLn) }()
	serveDone := make(chan error, 1)
	go func() { serveDone <- p.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err = <-serveDone:
	}
	p.Close()
	_ = ctlLn.Close()
	return firstErr(err, <-ctlDone)
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// readAllowlist reads the root-owned allowlist once, bounded: a valid file
// is at most nodeevidence.MaxAllowlist lines of at most 260 bytes, far under
// the bound.
func readAllowlist(path string) ([]nodeevidence.Endpoint, error) {
	f, err := os.Open(path) // #nosec G304 -- fixed per-instance path under /etc/cilock-node
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	const most = 64 << 10
	b, err := io.ReadAll(io.LimitReader(f, most+1))
	if err != nil {
		return nil, err
	}
	if len(b) > most {
		return nil, fmt.Errorf("%s: over %d bytes", path, most)
	}
	allow, err := nodeevidence.ParseAllowlist(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return allow, nil
}
