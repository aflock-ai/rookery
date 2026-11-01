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
)

// nodeRunnerServeCmd runs only the runner socket role, with no key and no
// platform registration, so the runner forks' end-to-end suites can run
// against the real server (cilockd-runner-protocol-p3-p4.md D9). Without a
// builder grant it hardens nothing and it signs nothing. It ships no unit; it
// goes away once cilock node serve runs the role on an unregistered node.
func nodeRunnerServeCmd() *cobra.Command {
	var socket, enrollDir, callLog string
	var infra []string
	cmd := &cobra.Command{
		Use:    "runner-serve",
		Short:  "EXPERIMENTAL: serve only the CI runner socket, unsigned (for runner end-to-end tests)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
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
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "cilock node runner-serve: listening on %s for %s (no grant: nothing is hardened or signed)\n", socket, e.Unit)
			if err := srv.Serve(cmd.Context(), ln); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&socket, "socket", nodeevidence.RunnerSocketPath, "runner socket path (mode 0600)")
	cmd.Flags().StringVar(&enrollDir, "enrollment-dir", runnersock.EnrollmentDir, "directory holding the one <unit>.json runner enrollment")
	cmd.Flags().StringArrayVar(&infra, "infrastructure-network", nil, "a Docker network the node runs as infrastructure, joined without resource_create (repeatable; the builder grant names these once it exists)")
	cmd.Flags().StringVar(&callLog, "runner-call-log", "", "write every request and answer, job tokens removed, to this new file (end-to-end tests only)")
	return cmd
}

// newRunnerHandle is 128 bits from the CSPRNG as 32 lowercase hex.
func newRunnerHandle() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail on Linux; a handle must never be predictable
	}
	return hex.EncodeToString(b[:])
}
