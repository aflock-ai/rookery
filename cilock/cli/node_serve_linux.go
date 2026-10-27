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
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodelaunch"
	"github.com/aflock-ai/rookery/cilock/internal/nodeserve"
	"github.com/aflock-ai/rookery/cilock/internal/nodeshim"
	"github.com/spf13/cobra"
)

// nodeServeCmd is a thin entry over package nodeserve, which holds the node
// role so other hosts (the cilockd node role) can run it too
// (alps2-node-signer.md C6c-3a). Receipts are signed by the enrolled TPM node
// key, timestamped by the platform TSA and uploaded to the registration's
// tenant. Collections are signed through each launch's sign.sock as the
// node's one agent principal; serve refuses to start without one, or with
// one from another tenant, and renews it with the node key before it
// expires (docs/design/planned/node-principal-renewal.md section 9).
func nodeServeCmd() *cobra.Command {
	var device, stateDir, platformURL, socket, statusSocket string
	maxLaunchConns := launchCap(nodelaunch.DefaultMaxLaunchConns)
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "EXPERIMENTAL: serve agent launches on the node socket",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := nodeserve.Preflight(platformURL, stateDir)
			if err != nil {
				return err
			}
			// One agent principal per node (dogfood): enrolled in the node's
			// own agent store and held to the registration's tenant.
			agent, err := nodeserve.NodeAgentFor(stateDir, platformURL, st.TenantID)
			if err != nil {
				return err
			}
			srv, closeAll, err := nodeserve.Build(device, platformURL, st, agent)
			if err != nil {
				return err
			}
			defer closeAll()
			srv.MaxLaunchConns = int(maxLaunchConns)
			// Renew the principal before it expires, with the node key, until
			// serve returns; stopped before closeAll releases the TPM.
			renewCtx, stopRenew := context.WithCancel(cmd.Context())
			renewDone := make(chan struct{})
			go func() {
				defer close(renewDone)
				agent.RenewLoop(renewCtx, time.Minute, func(format string, args ...any) {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), format+"\n", args...)
				})
			}()
			defer func() { stopRenew(); <-renewDone }()
			if err := srv.Sweep(cmd.Context()); err != nil {
				return err
			}
			ln, err := nodeserve.Listen(socket)
			if err != nil {
				return err
			}
			defer func() { _ = os.Remove(socket) }()
			// status.sock is 0666: anyone on the host may ask what the node
			// runs. It answers node.status only and changes nothing.
			sln, err := nodeserve.ListenUnixAt(statusSocket, 0o666)
			if err != nil {
				return err
			}
			defer func() { _ = os.Remove(statusSocket) }()
			go func() {
				if err := srv.ServeStatus(cmd.Context(), sln); err != nil && cmd.Context().Err() == nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "cilock node serve: status socket stopped: %v\n", err)
				}
			}()
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "cilock node serve: listening on %s for tenant %s, status on %s\n", socket, st.TenantID, statusSocket)
			if err := srv.Serve(cmd.Context(), ln); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		},
	}
	nodeFlags(cmd, &device, &stateDir)
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "https URL of the platform the node registered with (required)")
	cmd.Flags().StringVar(&socket, "socket", nodeevidence.NodeSocketPath, "launch socket path")
	cmd.Flags().Var(&maxLaunchConns, "max-launch-conns",
		"launch requests judged at once on the launch socket; one past it is refused node-busy (retryable), and a --wait launch frees its slot once started")
	cmd.Flags().StringVar(&statusSocket, "status-socket", nodeevidence.StatusSocketPath, "read-only node.status socket path (mode 0666)")
	return cmd
}

// launchCap is --max-launch-conns: an int refused as it is parsed when it is
// under 1, so a bad value is a usage error before anything is opened.
type launchCap int

func (c *launchCap) String() string { return strconv.Itoa(int(*c)) }
func (c *launchCap) Type() string   { return "int" }
func (c *launchCap) Set(s string) error {
	n, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	if n < 1 {
		return fmt.Errorf("want at least 1, got %d", n)
	}
	*c = launchCap(n)
	return nil
}

// nodeShimCmd is the unit's ExecStart: it measures the agent, handshakes
// with the node on ctl.sock and execs the agent only on go.
func nodeShimCmd() *cobra.Command {
	var instance string
	cmd := &cobra.Command{
		Use:    "shim",
		Short:  "EXPERIMENTAL: the cilock-agent@.service entry point (not for direct use)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			s, err := nodeshim.New(instance)
			if err != nil {
				return err
			}
			return s.Run()
		},
	}
	cmd.Flags().StringVar(&instance, "instance", "", "the agent user (%i of cilock-agent@.service)")
	_ = cmd.MarkFlagRequired("instance")
	return cmd
}
