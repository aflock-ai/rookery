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
	"crypto"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/ec2imds"
	"github.com/aflock-ai/rookery/cilock/internal/nodelaunch"
	"github.com/aflock-ai/rookery/cilock/internal/nodeserve"
	"github.com/aflock-ai/rookery/cilock/internal/nodeshim"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/workspacejob"
	"github.com/aflock-ai/rookery/cilock/internal/workspacenode"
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
	var compute bool
	var computeAgent string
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
			srv, nodeKey, closeAll, err := nodeserve.Build(device, platformURL, st, agent)
			if err != nil {
				return err
			}
			defer closeAll()
			ctx, stop := context.WithCancel(cmd.Context())
			defer stop()
			// A compute workspace's role (c6f.md): it polls for grants and
			// serves the workspace link until serve returns. It is stopped,
			// and waited for, before closeAll releases the node key.
			roleWait := func() error { return nil }
			if compute {
				if roleWait, err = startComputeRole(ctx, stop, cmd, platformURL, stateDir, st.TenantID, nodeKey, srv, computeAgent); err != nil {
					return err
				}
				defer func() { stop(); _ = roleWait() }()
			}
			srv.MaxLaunchConns = int(maxLaunchConns)
			// Renew the principal before it expires, with the node key, until
			// serve returns; stopped before closeAll releases the TPM.
			defer startRenewal(cmd, agent)()
			if err = srv.Sweep(cmd.Context()); err != nil {
				return err
			}
			ln, err := nodeserve.Listen(socket)
			if err != nil {
				return err
			}
			defer func() { _ = os.Remove(socket) }()
			if err = serveStatus(cmd, srv, statusSocket); err != nil {
				return err
			}
			defer func() { _ = os.Remove(statusSocket) }()
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "cilock node serve: listening on %s for tenant %s, status on %s\n", socket, st.TenantID, statusSocket)
			if err := srv.Serve(ctx, ln); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			// The launch socket also stops when the compute role does, so
			// systemd restarts the whole node rather than a node without it.
			stop()
			return roleWait()
		},
	}
	nodeFlags(cmd, &device, &stateDir)
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "https URL of the platform the node registered with (required)")
	cmd.Flags().StringVar(&socket, "socket", nodeevidence.NodeSocketPath, "launch socket path")
	cmd.Flags().Var(&maxLaunchConns, "max-launch-conns",
		"launch requests judged at once on the launch socket; one past it is refused node-busy (retryable), and a --wait launch frees its slot once started")
	cmd.Flags().StringVar(&statusSocket, "status-socket", nodeevidence.StatusSocketPath, "read-only node.status socket path (mode 0666)")
	cmd.Flags().BoolVar(&compute, "compute", false,
		"also serve as a Pushgate compute workspace: poll for grants for this EC2 instance's pushgate:workspace tag and serve the workspace link")
	cmd.Flags().StringVar(&computeAgent, "compute-agent", "",
		"with --compute, run each step as a launched box of this enabled agent account (without it the workspace runs no step)")
	return cmd
}

// startRenewal renews the node's agent principal until the returned stop.
func startRenewal(cmd *cobra.Command, agent *nodeserve.NodeAgent) (stop func()) {
	ctx, cancel := context.WithCancel(cmd.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		agent.RenewLoop(ctx, time.Minute, func(format string, args ...any) {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), format+"\n", args...)
		})
	}()
	return func() { cancel(); <-done }
}

// serveStatus serves status.sock, mode 0666: anyone on the host may ask what
// the node runs. It answers node.status only and changes nothing.
func serveStatus(cmd *cobra.Command, srv *nodelaunch.Server, path string) error {
	sln, err := nodeserve.ListenUnixAt(path, 0o666)
	if err != nil {
		return err
	}
	go func() {
		if err := srv.ServeStatus(cmd.Context(), sln); err != nil && cmd.Context().Err() == nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "cilock node serve: status socket stopped: %v\n", err)
		}
	}()
	return nil
}

// startComputeRole starts the compute role; its end stops the whole node
// (stop), so systemd restarts it rather than run a node without the role.
// wait returns once the role has ended, with its error.
func startComputeRole(ctx context.Context, stop func(), cmd *cobra.Command, platformURL, stateDir, tenant string, nodeKey crypto.Signer,
	srv *nodelaunch.Server, agent string,
) (wait func() error, err error) {
	role, err := computeRole(ctx, platformURL, stateDir, tenant, nodeKey, func(format string, args ...any) {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "cilock node serve: "+format+"\n", args...)
	})
	if err != nil {
		return nil, err
	}
	withBoxRunner(role, srv, agent)
	done := make(chan struct{})
	var roleErr error
	go func() { defer close(done); roleErr = role.Serve(ctx); stop() }()
	return func() error { <-done; return roleErr }, nil
}

// computeRole is the compute workspace role for this instance. The tenant
// tag must name the tenant the node registered into: a node never polls for
// another tenant's workspace. The workspace tag is a hint the platform checks
// against the instance it verified this node's EK on (c6d.md C6D-D2).
func computeRole(ctx context.Context, platformURL, stateDir, tenant string, nodeKey crypto.Signer, logf func(string, ...any)) (*workspacenode.Role, error) {
	imds := ec2imds.Client{}
	id, err := imds.Read(ctx)
	if err != nil {
		return nil, fmt.Errorf("--compute: %w", err)
	}
	if id.TenantID != tenant {
		return nil, fmt.Errorf("--compute: this instance is tagged for tenant %s, the node is registered in %s", id.TenantID, tenant)
	}
	ws, err := imds.Workspace(ctx)
	if err != nil {
		return nil, fmt.Errorf("--compute: %w", err)
	}
	u, err := url.Parse(platformURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("--compute: platform URL %q names no host", platformURL)
	}
	base := strings.TrimRight(platformURL, "/")
	return &workspacenode.Role{
		Poller:    workspacenode.Poller{PlatformURL: base, TenantID: tenant, WorkspaceID: ws, NodeKey: nodeKey},
		Reflector: net.JoinHostPort(u.Hostname(), workspacenode.ReflectorPort),
		Dir:       filepath.Join(stateDir, "compute"),
		Logf:      logf,
	}, nil
}

// withBoxRunner makes role run each step as a launched box of agent
// (pushgate-compute/c6h.md). Without an agent the role serves the link and
// runs no step (C6F-D5).
func withBoxRunner(role *workspacenode.Role, srv *nodelaunch.Server, agent string) {
	if agent == "" {
		return
	}
	job := &workspacejob.Job{}
	runner := &workspacenode.BoxRun{Job: job, Launch: srv.Launch, Agent: agent,
		LaunchDir: filepath.Join(nodeunit.LaunchDir, agent), Repo: nodeunit.ComputeRepoDir, Cilock: nodeunit.ShimPath,
		ModCache: &workspacenode.ModCache{Repo: nodeunit.ComputeRepoDir, Tree: nodeunit.FillTreeDir, Request: nodeunit.FillRequest,
			Out: nodeunit.FillOutDir, Dir: nodeunit.ComputeModCacheDir, Run: startFill,
			// Read before every fill, so a tag set on a running instance
			// holds from its next launch (C6H-D19).
			Private: ec2imds.Client{}.GoPrivate}}
	role.RepoDir, role.Step, role.Run, role.Results = nodeunit.ComputeRepoDir, job.Step, runner.Run, runner.Results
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

// startFill runs pushgate-fill.service and returns once it has ended
// (systemctl start waits for a oneshot unit), stopping it when ctx ends.
// polkit lets cilockd start and stop that one unit (nodeinstall.PolkitRule).
func startFill(ctx context.Context) error {
	c := exec.CommandContext(ctx, "systemctl", "start", nodeunit.FillUnitName) // #nosec G204 -- fixed program and unit
	c.Cancel = func() error {
		_ = exec.Command("systemctl", "stop", nodeunit.FillUnitName).Run() // #nosec G204 -- fixed program and unit
		return c.Process.Kill()
	}
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl start %s: %w: %s", nodeunit.FillUnitName, err, strings.TrimSpace(string(out)))
	}
	return nil
}
