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
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/keyguard"
)

// ServeOptions are `cilock -d`'s own flags (cilock-d.md §3.1).
type ServeOptions struct {
	// Listen is --listen, the loopback ip:port. Empty means CILOCKD_LISTEN,
	// then cilockd.ListenAddr; cilockd.Listen validates whichever wins.
	Listen string
	// User is --user: a developer's per-user daemon on the port Listen names.
	User bool
}

// serveListenEnv is the one listen variable the unit sets (cilock-d.md §3.2).
const serveListenEnv = "CILOCKD_LISTEN"

// serveEnvAllowed are the only CILOCK* variables the serve role reads: the
// two its root-owned unit may set. CILOCKD_PLATFORM_URL is the installed
// platform (installedPlatformEnv, daemon_mcp.go), which cilock-d.md §3.2
// predates; it is read from the daemon's own environment, never a caller's.
var serveEnvAllowed = map[string]bool{serveListenEnv: true, installedPlatformEnv: true}

// errUserModeNotBuilt is `cilock -d --user` until the per-user daemon lands:
// the listener admits exactly cilockd.ListenAddr (listen.go ValidateListen).
var errUserModeNotBuilt = errors.New("--user (a per-user daemon on its own port) is not in this version of cilock; nothing was started. Run `cilock -d` as a dedicated daemon account instead")

// serveProcess is what the serve role reads from its process, so a test can
// hand it another environment, euid or listener.
type serveProcess struct {
	env    []string
	euid   int
	stderr io.Writer
	serve  func(ctx context.Context, listen string, log io.Writer) error
}

// ServeRole is the `cilock -d` serve role: the loopback MCP listener (D1). It
// runs in the foreground until ctx ends or SIGINT/SIGTERM arrives and never
// forks (§3.1: Type=notify and launchd KeepAlive expect the process they
// started to be the server). RunDaemon has already refused every argument
// that is not one of ServeOptions.
func ServeRole(ctx context.Context, opts ServeOptions, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveRole(ctx, opts, serveProcess{env: os.Environ(), euid: os.Geteuid(), stderr: stderr, serve: serveListener})
}

// serveRole refuses what §3.2 and §3.3 refuse before anything binds, then does
// what the skipped Cobra path would have done (keyguard, policy hardening,
// legacy aliases) and serves.
func serveRole(ctx context.Context, opts ServeOptions, p serveProcess) error {
	if opts.User {
		return errUserModeNotBuilt
	}
	if p.euid == 0 {
		return errors.New("refusing to serve as root (daemon-serve-as-root): cilockd closes uid 0 at accept and would run every tool call as root; run it as a dedicated daemon account (cilockd on Linux, _cilockd on macOS)")
	}
	listen := opts.Listen
	for _, kv := range p.env {
		name, value, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "CILOCK") {
			continue
		}
		if !serveEnvAllowed[name] {
			return fmt.Errorf("refusing to start with %s in the environment: the signing service reads only %s and %s, which its init unit sets; unset %s and start it again", name, serveListenEnv, installedPlatformEnv, name)
		}
		if name == serveListenEnv && listen == "" {
			listen = value
		}
	}
	if listen == "" {
		listen = cilockd.ListenAddr
	}
	if st := keyguard.Protect(); st.Applied {
		_, _ = fmt.Fprintf(p.stderr, "cilockd: keyguard: process hardened (dumpable=%v yama=%d)\n", st.Dumpable, st.YamaPtraceScope)
	}
	if err := applyPolicyHardening(policyHardeningEnforce); err != nil {
		return err
	}
	attestation.RegisterLegacyAliases()
	return p.serve(ctx, listen, p.stderr)
}

// serveListener binds listen, runs the boot self-test, and serves the MCP
// listener until ctx ends. It is the listener `cilock daemon _serve` runs too.
func serveListener(ctx context.Context, listen string, log io.Writer) error {
	stateDir, err := cilockd.PublicStateDir()
	if err != nil {
		return err
	}
	ln, err := cilockd.Listen(ctx, listen)
	if err != nil {
		return err
	}
	// The boot self-test (cilockd.md §3.2). A failure still serves, but only
	// the self-test-failed status reply.
	id := cilockd.NewIdentity(stateDir, log)
	id.Check(ctx)
	// Every connection is identified before any HTTP is read (cilockd.md
	// §3.1, §3.3). A lookup that cannot be built closes every connection
	// while the self-test passes; it cannot pass.
	lookup, lerr := cilockd.NewPeerLookup()
	if lerr != nil {
		_, _ = fmt.Fprintln(log, "cilockd: peer lookup unavailable:", lerr)
		lookup = nil
	}
	cfg, err := daemonConfig(id, daemonInstalledPlatform(), Version)
	if err != nil {
		_ = ln.Close()
		return err
	}
	// Said at start, where the person who launched it reads it: a client run
	// as this same uid is closed at accept and sees only a connection reset.
	_, _ = fmt.Fprintf(log, "cilockd: serving MCP on http://%s/mcp as uid %d; clients must run as another user (this uid and root are refused)\n", ln.Addr(), os.Getuid())
	return runListener(ctx, ln, cfg, lookup, log, cilockd.NotifyReady)
}
