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
	"sync"
	"syscall"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/actionsjson"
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
	cmd.AddCommand(daemonInstallCmds()...)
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
	cmd.Flags().StringVar(&platform, "platform", "linux", "Target platform: linux (systemd unit), darwin (LaunchDaemon plist) or windows (install plan)")
	return cmd
}

// daemonListenerState is the daemon-listener check. Answered by cilockd as a
// tool call, the daemon is the listener that took the call, so it says so
// without a dial: a dial would come from the daemon's own uid, which the
// daemon closes at accept, and report not-listening while it answers
// (cilock-d-ux.md F15). Anywhere else it probes the port.
func daemonListenerState(cmd *cobra.Command) cilockd.ListenerState {
	if _, ok := daemonCaller(cmd); ok {
		return cilockd.ListenerState{Status: doctorPass, State: "listening", URL: servedListenerURL(),
			Detail: "answered by cilockd itself"}
	}
	return ownerThenLoopback(cmd.Context(), cilockd.ListenAddr)
}

// ownerThenLoopback asks the owner-only socket first, since cilockd serves it
// unless asked for TCP, and addr when there is no socket. A cilockd that
// answers only on addr is running, so it passes, but `cilock mcp` dials only
// the socket and will not reach it: the detail says so (#25388).
func ownerThenLoopback(ctx context.Context, addr string) cilockd.ListenerState {
	ch, err := cilockd.DefaultOwnerChannel(os.Getenv, os.Geteuid())
	if err != nil {
		return cilockd.ProbeListener(ctx, addr)
	}
	st, ok := ch.Probe(ctx)
	got := composeDaemonState(st, ok, func() cilockd.ListenerState {
		return cilockd.ProbeListener(ctx, addr)
	}, pipeAbsence(ch), ch.Where)
	if !ok && ch.Noun == cilockd.NounSocket && got.Status == doctorPass {
		got.Detail = loopbackOnlyNote(ch.Where)
	}
	return got
}

// loopbackOnlyNote is what a status or doctor report adds when cilockd
// answered on loopback TCP and not on sock, the socket `cilock mcp` dials. It
// is said only where this user has a socket path; elsewhere (Windows, macOS
// without TMPDIR) `cilock mcp` reaches cilockd some other way or not at all,
// and says why itself.
func loopbackOnlyNote(sock string) string {
	return "loopback TCP only: `cilock mcp` connects only to the owner-only socket " + sock +
		", which no cilockd serves, so an agent's `cilock mcp` will not reach this daemon; for that, run `cilock -d` as this user"
}

// pipeAbsence is why there is no cilockd service to ask, for a pipe channel; ""
// for any other channel or when there is one.
func pipeAbsence(ch cilockd.OwnerChannel) string {
	if ch.Noun != cilockd.NounPipe {
		return ""
	}
	if err := ch.Check(); err != nil {
		return err.Error()
	}
	return ""
}

// composeDaemonState is the one rule for what `daemon status` reports from the
// owner channel's probe (st, ok) and the loopback port (lb, asked only when the
// channel cannot answer for itself):
//   - the channel answered and the service is not merely stopped: that answer;
//   - no service, or a stopped one: whatever answered the port, as observed, and
//     only when nothing did, the missing or stopped service.
func composeDaemonState(st cilockd.ListenerState, ok bool, lb func() cilockd.ListenerState, why, where string) cilockd.ListenerState {
	switch {
	case ok && st.Kind != cilockd.DownStopped:
		return st
	case ok:
		return stoppedOrLoopback(st, lb())
	}
	return withServiceAbsence(lb(), why, where)
}

// stoppedOrLoopback is the loopback probe's report when something answered the
// port, and the stopped service's otherwise.
func stoppedOrLoopback(stopped, lb cilockd.ListenerState) cilockd.ListenerState {
	if lb.State != cilockd.StateNotListening {
		return lb
	}
	return stopped
}

// withServiceAbsence is the loopback probe's report, with the missing service
// named when nothing answered the port. Anything that did answer (cilockd, or
// something that is not cilockd) is reported as observed.
func withServiceAbsence(lb cilockd.ListenerState, why, where string) cilockd.ListenerState {
	if why == "" || lb.State != cilockd.StateNotListening {
		return lb
	}
	return cilockd.ListenerState{Status: doctorFail, State: cilockd.StateNotListening, URL: where, Detail: why + "; nothing answers " + cilockd.ListenAddr + " either"}
}

func daemonStatusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   statusUse,
		Short: "Report whether cilockd answers on its owner-only socket (Windows: pipe) or its loopback listener",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st := daemonListenerState(cmd)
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
				_, _ = fmt.Fprintln(out, string(actionsjson.Escape(b)))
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
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			// No explicit loopback address means the owner-only channel and
			// nothing binds 7717: the named pipe on Windows, the socket
			// elsewhere (cilockd-mcp-socket.md D6).
			if handled, err := serveOwnerPipe(ctx, listen, cmd.ErrOrStderr()); handled {
				return err
			}
			return serveListener(ctx, listen, cmd.ErrOrStderr())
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
	return serveHTTP(ctx, cilockd.IdentifyingListener(ln, cfg.Identity, lookup, log), cfg, ready)
}

// serveHTTP serves the MCP handler on ln, which has already decided who may
// connect (the identifying TCP listener or the owner-only socket's), until
// ctx ends.
func serveHTTP(ctx context.Context, ln net.Listener, cfg cilockd.Config, ready func() error) error {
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
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// servedListener is the address this daemon process serves MCP on, set when it
// starts, so the live daemon_status tool reports the listener that took the
// call and not a port it never opened.
var (
	servedMu       sync.RWMutex
	servedListener string
)

func setServedListener(url string) {
	servedMu.Lock()
	defer servedMu.Unlock()
	servedListener = url
}

func servedListenerURL() string {
	servedMu.RLock()
	defer servedMu.RUnlock()
	if servedListener != "" {
		return servedListener
	}
	return "http://" + cilockd.ListenAddr
}
