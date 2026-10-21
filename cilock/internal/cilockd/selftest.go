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

package cilockd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// CodeIdentitySelfTestFailed is the one answer a daemon whose self-test failed
// gives (cilockd.md §3.2, §4.5).
const CodeIdentitySelfTestFailed = "daemon-identity-selftest-failed"

// PublicStateDir is the world-readable directory this OS's unit creates for
// state.json (§2.2, §11.3): on Linux the systemd RuntimeDirectory=cilockd-public,
// on macOS the layout's DarwinPublicDir, since /run does not exist there
// (cilock-d-ux.md F9).
func PublicStateDir() string { return publicStateDirFor(runtime.GOOS) }

func publicStateDirFor(goos string) string {
	if goos == goosDarwin {
		return DarwinPublicDir
	}
	return "/run/cilockd-public"
}

// selfTest is the positive control of §3.2 and test 26. It opens a loopback
// pair on a private listener, never the serving one, and hands both ends to
// check, the OS's own assertion that the lookup function names this process
// for the dialing socket (systemSelfCheck).
func selfTest(ctx context.Context, check func(client, srv *net.TCPConn) error) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	deadline, _ := ctx.Deadline()
	_ = ln.SetDeadline(deadline)
	nc, err := (&net.Dialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
	if err != nil {
		return err
	}
	defer func() { _ = nc.Close() }()
	client, ok := nc.(*net.TCPConn)
	if !ok {
		return fmt.Errorf("self-test dial returned %T", nc)
	}
	// Another local process can dial the ephemeral port first; skip it.
	var srv *net.TCPConn
	for srv == nil {
		c, err := ln.AcceptTCP()
		if err != nil {
			return err
		}
		if c.RemoteAddr().String() == client.LocalAddr().String() {
			srv = c
		} else {
			_ = c.Close()
		}
	}
	defer func() { _ = srv.Close() }()
	return check(client, srv)
}

// Identity holds the latest self-test result. It is false until the first
// Check, so nothing is served on an identity that was never tested.
type Identity struct {
	mu        sync.Mutex
	run       func(context.Context) error
	statePath string
	log       io.Writer
	checked   bool
	passed    atomic.Bool
}

// NewIdentity runs the real lookup and records transitions in
// stateDir/state.json, logging each to log.
func NewIdentity(stateDir string, log io.Writer) *Identity {
	return &Identity{run: func(ctx context.Context) error {
		return selfTestSettled(ctx, systemSelfCheck)
	}, statePath: filepath.Join(stateDir, "state.json"), log: log}
}

// selfTestAttempts bounds the fresh pairs an ambiguous self-test is retried
// on. The self-test reads the whole connection table for a pair it has just
// opened, and on a host running many concurrent test suites that read has
// been seen to report the pair peer-ambiguous; failing the daemon to
// status-only on one such read would refuse every caller until the next
// status call. Only ambiguity is retried, on a new pair each time: a parser
// that is actually wrong is ambiguous on every attempt, and any other
// failure, a wrong uid or inode above all, fails on the first.
const selfTestAttempts = 3

func selfTestSettled(ctx context.Context, check func(client, srv *net.TCPConn) error) error {
	var err error
	for range selfTestAttempts {
		var pe *PeerError
		if err = selfTest(ctx, check); !errors.As(err, &pe) || pe.Reason != reasonPeerAmbiguous {
			return err
		}
	}
	return err
}

// Passed reports the latest self-test result.
func (id *Identity) Passed() bool { return id.passed.Load() }

// Check runs the self-test, at boot and on every status call (§11.3), and on
// a change of result rewrites state.json. A write failure is logged and does
// not change the answer: state.json is Declared, never an input.
func (id *Identity) Check(ctx context.Context) bool {
	id.mu.Lock()
	defer id.mu.Unlock()
	// The verdict is daemon-wide, so no caller may decide it: a status
	// request that disconnects mid-check must not record a failure. The run
	// keeps ctx's values but not its cancellation; selfTest bounds itself.
	err := id.run(context.WithoutCancel(ctx))
	pass := err == nil
	if id.checked && pass == id.passed.Load() {
		return pass
	}
	id.checked = true
	id.passed.Store(pass)
	st := map[string]any{"state": "serving", "identity_selftest": statusPass, "at": time.Now().UTC().Format(time.RFC3339)}
	line := "cilockd: selftest: pass"
	if !pass {
		st["state"], st["identity_selftest"], st["refusal"] = "serving-status-only", statusFail, selfTestRefusal()
		line = "cilockd: selftest: fail: " + err.Error()
	}
	if werr := writeState(id.statePath, st); werr != nil {
		line += " (state.json not written: " + werr.Error() + ")"
	}
	if id.log != nil {
		_, _ = fmt.Fprintln(id.log, line)
	}
	return pass
}

// writeState replaces path whole, mode 0644 whatever the umask (§2.2).
func writeState(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	_, werr := f.Write(append(b, '\n'))
	err = errors.Join(werr, f.Chmod(0o644), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// selfTestRefusal carries the failed state and its remediation and nothing
// else: no uid, identity, workspace, credential, principal or entry (§3.2,
// formal-basis.md §2).
func selfTestRefusal() *Refusal {
	r := newRefusal(CodeIdentitySelfTestFailed, "caller-identity", ActorOperator,
		"cilockd cannot identify callers on this host, so it serves only this reply. No client action. Operator: "+
			selfTestSourceCheck()+", then restart cilockd; if the self-test still fails, file this OS build",
		map[string]string{"os_build": osBuild()})
	r.MissingEvidence = []any{"identity-lookup"}
	return r
}

// selfTestSourceCheck names what the operator checks: the identity source of
// this OS (docs/design/cilockd/macos.md §2.4 for darwin).
func selfTestSourceCheck() string {
	if runtime.GOOS == goosDarwin {
		return "check that sysctl net.inet.tcp.pcblist_n and kern.proc.pid are readable by cilockd's account " +
			"(the pcblist_n layout is private to each macOS build, so a new build can break it)"
	}
	return "check that the kernel answers NETLINK_SOCK_DIAG and /proc/net/tcp is readable in cilockd's network namespace"
}
