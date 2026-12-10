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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeserve"
	"github.com/aflock-ai/rookery/cilock/internal/runnersock"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// nodeRunnerServeCmd runs only the runner socket role, with no key and no
// platform registration, so the runner forks' end-to-end suites can run
// against the real server (cilockd-runner-protocol-p3-p4.md D9). It signs
// nothing. With the --grant-* flags it holds a builder grant verified under a
// test root (cilockd-builder-grant-p2.md §3, option 1); nothing is hardened
// until the matcher (S6) reads it. It ships no unit; it goes away once cilock
// node serve runs the role on an unregistered node.
func nodeRunnerServeCmd() *cobra.Command {
	var socket, enrollDir, callLog string
	var infra []string
	var grant runnerServeGrant
	cmd := &cobra.Command{
		Use:    "runner-serve",
		Short:  "EXPERIMENTAL: serve only the CI runner socket, unsigned (for runner end-to-end tests)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			trust, fetch, err := grant.load()
			if err != nil {
				return err
			}
			e, err := runnersock.ReadEnrollment(enrollDir)
			if err != nil {
				return err
			}
			bus, err := runnersock.ConnectSystemBus()
			if err != nil {
				return fmt.Errorf("system bus: %w", err)
			}
			defer func() { _ = bus.Close() }()
			srv := &runnersock.Server{
				Admission: &runnersock.Admission{Unit: e.Unit, Units: bus, Proc: runnersock.HostProc{}},
				Jobs:      &runnersock.Jobs{NewHandle: newRunnerHandle, Now: time.Now, InfraNetworks: map[string]bool{}},
			}
			for _, n := range infra {
				srv.Jobs.InfraNetworks[n] = true
			}
			if callLog != "" {
				l, closer, lerr := runnersock.OpenCallLog(callLog)
				if lerr != nil {
					return fmt.Errorf("call log: %w", lerr)
				}
				defer func() { _ = closer.Close() }()
				srv.Log = l
			}
			ln, err := nodeserve.ListenUnixAt(socket, 0o600)
			if err != nil {
				return err
			}
			defer func() { _ = os.Remove(socket) }()
			// The grant poller ends with RunE, also when Serve fails while the command's context is still live.
			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()
			_, state := startTestGrant(ctx, trust, fetch, cmd.ErrOrStderr())
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "cilock node runner-serve: listening on %s for %s (%s; nothing is hardened or signed)\n", socket, e.Unit, state)
			if err := srv.Serve(ctx, ln); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&socket, "socket", nodeevidence.RunnerSocketPath, "runner socket path (mode 0600)")
	cmd.Flags().StringVar(&enrollDir, "enrollment-dir", runnersock.EnrollmentDir, "directory holding the one <unit>.json runner enrollment")
	cmd.Flags().StringArrayVar(&infra, "infrastructure-network", nil, "a Docker network the node runs as infrastructure, joined without resource_create (repeatable; the builder grant names these once it exists)")
	grant.flags(cmd.Flags())
	cmd.Flags().StringVar(&callLog, "runner-call-log", "", "write every request and answer, job tokens removed, to this new file (end-to-end tests only)")
	return cmd
}

// flags names the test grant's files and identity on runner-serve (node_runner_serve_grant.go).
func (g *runnerServeGrant) flags(fs *pflag.FlagSet) {
	fs.StringVar(&g.Statement, "grant-statement", "", "TEST ONLY: a node-builder-grant/v1 envelope file, read again every 10 minutes")
	fs.StringVar(&g.Root, "grant-root", "", "TEST ONLY: PEM root(s) the grant's signing leaves chain to")
	fs.StringVar(&g.TSA, "grant-tsa", "", "TEST ONLY: PEM certificate(s) of the TSA that stamped the grant")
	fs.StringVar(&g.Registration, "grant-registration-gitoid", "", "TEST ONLY: the node's registration gitoid the grant must name")
	fs.StringVar(&g.Tenant, "grant-tenant", "", "TEST ONLY: the tenant id the grant must name")
	fs.StringVar(&g.NodeID, "grant-node-id", "", "TEST ONLY: the node SPIFFE id the grant must name")
	fs.StringVar(&g.Signer, "grant-platform-signer", "", "TEST ONLY: the platform signer's email SAN, which countersigns a grant and signs a revocation")
	fs.StringVar(&g.Issuer, "grant-platform-issuer", "", "TEST ONLY: the OIDC issuer in the platform signer's leaf")
}

// newRunnerHandle is 128 bits from the CSPRNG as 32 lowercase hex.
func newRunnerHandle() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail on Linux; a handle must never be predictable
	}
	return hex.EncodeToString(b[:])
}
