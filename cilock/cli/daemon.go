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

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/spf13/cobra"
)

// experimentalDaemonEnv gates the whole `cilock daemon` group. Unset, the
// command is not registered at all, so the default CLI surface (help,
// completion, docs, every command walk) is byte-for-byte unchanged.
const experimentalDaemonEnv = "CILOCK_EXPERIMENTAL_DAEMON"

// statusUse is the `status` subcommand name shared by agent, pushgate, and daemon.
const statusUse = "status"

func experimentalDaemonEnabled() bool { return os.Getenv(experimentalDaemonEnv) == "1" }

// DaemonCmd is the experimental cilockd group (cilockd.md §11).
func DaemonCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "daemon",
		Short:  "EXPERIMENTAL: the cilockd signing daemon (Linux, Phase 1 skeleton)",
		Hidden: true,
	}
	cmd.AddCommand(daemonRenderCmd(), daemonStatusCmd(), daemonServeCmd(), daemonMCPParityCmd())
	return cmd
}

func daemonRenderCmd() *cobra.Command {
	var platform string
	cmd := &cobra.Command{
		Use:   "render",
		Short: "Print the init-system unit for cilockd; writes and installs nothing",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			unit, err := cilockd.Render(platform)
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), unit)
			return err
		},
	}
	cmd.Flags().StringVar(&platform, "platform", "linux", "Target platform: linux (systemd unit) or darwin (LaunchDaemon plist)")
	return cmd
}

func daemonStatusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   statusUse,
		Short: "Report whether cilockd answers on its loopback listener",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st := cilockd.ProbeListener(cmd.Context(), cilockd.ListenAddr)
			check := DoctorCheck{Name: "daemon-listener", Status: st.Status, Detail: st.URL + ": " + st.State}
			if st.Detail != "" {
				check.Detail += " (" + st.Detail + ")"
			}
			out := cmd.OutOrStdout()
			if asJSON {
				b, err := json.MarshalIndent(struct {
					OK     bool          `json:"ok"`
					Checks []DoctorCheck `json:"checks"`
				}{st.Status == doctorPass, []DoctorCheck{check}}, "", "  ")
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintln(out, string(b))
			} else {
				_, _ = fmt.Fprintf(out, "%s %s %s\n", doctorMark(check.Status), check.Name, check.Detail)
			}
			if st.Status != doctorPass {
				cmd.SilenceUsage = true
				return errors.New("cilock daemon status: daemon-listener " + st.State)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	return cmd
}

// daemonServeCmd is what the unit runs. Every request passes the guard and the
// accept decision; then GET /mcp is 405, POST /mcp is the stateless MCP server
// (status, identity and the command tools), and every other route is 404
// (cilockd.Handler).
func daemonServeCmd() *cobra.Command {
	var listen string
	cmd := &cobra.Command{
		Use:    "_serve",
		Short:  "Run the cilockd listener (what the init system runs)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if listen == "" {
				listen = os.Getenv("CILOCKD_LISTEN")
			}
			if listen == "" {
				listen = cilockd.ListenAddr
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			ln, err := cilockd.Listen(ctx, listen)
			if err != nil {
				return err
			}
			// The boot self-test (cilockd.md §3.2). A failure still serves,
			// but only the self-test-failed status reply.
			id := cilockd.NewIdentity(cilockd.PublicStateDir, cmd.ErrOrStderr())
			id.Check(ctx)
			// Every connection is identified before any HTTP is read
			// (cilockd.md §3.1, §3.3). A lookup that cannot be built closes
			// every connection while the self-test passes; it cannot pass.
			lookup, lerr := cilockd.NewPeerLookup()
			if lerr != nil {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "cilockd: peer lookup unavailable:", lerr)
				lookup = nil
			}
			cfg, err := daemonConfig(id, daemonInstalledPlatform(), Version)
			if err != nil {
				return err
			}
			return runListener(ctx, ln, cfg, lookup, cmd.ErrOrStderr(), cilockd.NotifyReady)
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "", "Listen address; only "+cilockd.ListenAddr+" is accepted")
	return cmd
}

// runListener is the listener `_serve` runs, from the identifying listener
// to the MCP server, until ctx ends. lookup is the kernel's connection table;
// it is the one part a test replaces, because a test runs as one uid and the
// daemon refuses its own (daemon_conformance_test.go).
func runListener(ctx context.Context, ln net.Listener, cfg cilockd.Config, lookup cilockd.PeerLookup, log io.Writer, ready func() error) error {
	h, err := cilockd.Handler(cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           h,
		ConnContext:       cilockd.ConnContext,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := ready(); err != nil {
		return err
	}
	if err := srv.Serve(cilockd.IdentifyingListener(ln, cfg.Identity, lookup, log)); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
