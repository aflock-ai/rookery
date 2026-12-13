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
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/keyguard"
)

// ServeOptions are `cilock -d`'s own flags (cilock-d.md §3.1).
type ServeOptions struct {
	// Listen is --listen, the loopback ip:port. Empty means CILOCKD_LISTEN,
	// then the owner-only socket; cilockd.Listen validates an address.
	Listen string
	// User is --user: the owner-only socket (docs/design/planned/
	// cilockd-mcp-socket.md D1), which a flagless start serves too (D6). It
	// refuses a loopback address.
	User bool
}

// serveListenEnv is the one listen variable the unit sets (cilock-d.md §3.2).
const serveListenEnv = "CILOCKD_LISTEN"

// serveEnvAllowed are the only CILOCK* variables the serve role reads: the
// two its root-owned unit may set. CILOCKD_PLATFORM_URL is the installed
// platform (installedPlatformEnv, daemon_mcp.go), which cilock-d.md §3.2
// predates; it is read from the daemon's own environment, never a caller's.
var serveEnvAllowed = map[string]bool{serveListenEnv: true, installedPlatformEnv: true}

// errUserWithListen is `cilock -d --user` together with a loopback address:
// the two are different listeners and a daemon serves one.
var errUserWithListen = errors.New("--user serves the owner-only socket and --listen (or CILOCKD_LISTEN) serves loopback TCP; use one of them, and nothing was started")

// serveProcess is what the serve role reads from its process, so a test can
// hand it another environment, euid or listener.
type serveProcess struct {
	env    []string
	euid   int
	stderr io.Writer
	serve  func(ctx context.Context, listen string, log io.Writer) error
}

// ServeRole is the `cilock -d` serve role: the owner-only MCP socket, or the
// loopback listener (D1) when an address is given. It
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
	if p.euid == 0 {
		return errors.New("refusing to serve as root (daemon-serve-as-root): cilockd closes uid 0 at accept and would run every tool call as root; run it as a dedicated daemon account (cilockd on Linux, _cilockd on macOS)")
	}
	listen, why := opts.Listen, "--listen"
	for _, kv := range p.env {
		name, value, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "CILOCK") {
			continue
		}
		if !serveEnvAllowed[name] {
			return fmt.Errorf("refusing to start with %s in the environment: the signing service reads only %s and %s, which its init unit sets; unset %s and start it again", name, serveListenEnv, installedPlatformEnv, name)
		}
		if name == serveListenEnv && listen == "" {
			listen, why = value, serveListenEnv
		}
	}
	if opts.User && listen != "" {
		return errUserWithListen
	}
	// No address means the owner-only socket, with or without --user
	// (docs/design/planned/cilockd-mcp-socket.md D6). Loopback TCP is served
	// only when someone asked for it, and the start log says who.
	if listen != "" {
		if err := cilockd.ValidateListen(listen); err != nil {
			return err
		}
		logLoopbackTCP(p.stderr, listen, why)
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

// logLoopbackTCP is the one start line that says loopback TCP, not the
// owner-only socket, is the door asked for and what asked. It runs before the
// bind, so it says "requested"; the listener's own line says when it serves.
func logLoopbackTCP(log io.Writer, listen, why string) {
	_, _ = fmt.Fprintf(log, "cilockd: loopback TCP %s requested by %s; without it cilock -d serves the owner-only socket and no TCP port\n", listen, why)
}

// serveListener serves MCP until ctx ends: on the owner-only socket when listen
// is empty, else on the loopback address it names. It is what `cilock daemon
// _serve` runs too.
func serveListener(ctx context.Context, listen string, log io.Writer) error {
	if listen == "" {
		return serveOwner(ctx, log)
	}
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
	setServedListener("http://" + ln.Addr().String())
	_, _ = fmt.Fprintf(log, "cilockd: serving MCP on http://%s/mcp as uid %d; clients must run as another user (this uid and root are refused)\n", ln.Addr(), os.Getuid())
	return runListener(ctx, ln, cfg, lookup, log, cilockd.NotifyReady)
}

// serveOwner is the per-user daemon: it binds the owner-only socket, runs the
// self-test that dials it, and serves MCP to the one uid that owns it. It
// opens no TCP port.
func serveOwner(ctx context.Context, log io.Writer) error {
	uid := os.Geteuid()
	s, err := cilockd.DefaultOwnerSocket(os.Getenv, uid)
	if err != nil {
		return err
	}
	ln, err := cilockd.ListenOwner(ctx, s, uid)
	if err != nil {
		return err
	}
	id := cilockd.NewOwnerIdentity(s, uid, log)
	id.Check(ctx)
	cfg, err := ownerDaemonConfig(id, daemonInstalledPlatform(), Version, "unix:"+s.Path, uid)
	if err != nil {
		_ = ln.Close()
		return err
	}
	withOwnerMint(&cfg, uid)
	setServedListener(cfg.Listener)
	warnLoopbackHeld(log, cilockd.ListenAddr)
	cwd, home := staleRoots()
	warnStaleRegistrations(log, "cilockd", cwd, home)
	_, _ = fmt.Fprintf(log, "cilockd: serving MCP on the owner-only socket %s as uid %d; only this uid is served, and no MCP is served on TCP\n", s.Path, uid)
	return serveHTTP(ctx, cilockd.OwnerListener(ln, id, uid, log), cfg, cilockd.NotifyReady)
}

// warnLoopbackHeld says, to the person who started a flagless cilockd, when
// something is listening on the loopback port cilockd used to serve. The daemon
// does not serve it now, so any agent still registered against that address is
// sending its token to whatever holds it: it must be registered again.
func warnLoopbackHeld(log io.Writer, addr string) {
	c, err := net.DialTimeout("tcp4", addr, 300*time.Millisecond)
	if err != nil {
		return
	}
	_ = c.Close()
	_, _ = fmt.Fprintf(log, "cilockd: warning: something is listening on %s, which cilockd no longer serves. An agent still registered against http://%s/mcp sends its token to that process, not to cilockd (and whoever binds that port while cilockd is down receives it): register it again with the line `cilock mcp config <client>` prints, and remove the old entry\n", addr, addr)
}
