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

// jade:ring local

package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// The serve role is selected by the exact first token and nothing else
// (cilock-d.md §3.2 step 2). Every row that is not exactly "-d" first must
// fall through to Cobra, including the ones that contain a "-d" later.
func TestIsDaemonInvocationExactFirstToken(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"-d"}, true},
		{[]string{"-d", "--user"}, true},
		{[]string{"-d", "run"}, true}, // selected, then refused by RunDaemon
		{nil, false},
		{[]string{}, false},
		{[]string{"run", "-d", ".", "--", "true"}, false},
		{[]string{"policy", "prove", "-d", "."}, false},
		{[]string{"daemon", "-d"}, false},
		{[]string{"--d"}, false},
		{[]string{"-dx"}, false},
		{[]string{"-d=1"}, false},
		{[]string{"--daemon"}, false},
		{[]string{" -d"}, false},
	}
	for _, c := range cases {
		if got := IsDaemonInvocation(c.args); got != c.want {
			t.Errorf("IsDaemonInvocation(%q) = %v, want %v", c.args, got, c.want)
		}
	}
}

// `cilock -d` followed by anything other than its own flags is a usage error:
// exit 64 (CLI-6), the §3.1 sentence, and a pointer to a command that exists in
// every build. It never names `cilock daemon <verb>`, which is hidden unless
// CILOCK_EXPERIMENTAL_DAEMON=1, so following the hint cannot fail with
// "unknown command" (cilock-d-ux.md F2, F10).
func TestRunDaemonRefusesAnythingButItsOwnFlags(t *testing.T) {
	for _, rest := range [][]string{
		{"run"},
		{"run", "--", "true"},
		{"status"},
		{"--user", "status"},
		{"--workingdir", "."},
		{"-x"},
		{"--", "anything"},
		{"--listen"}, // missing value
		{"--help"},
		{"-h"},
	} {
		var stderr bytes.Buffer
		code := RunDaemon(context.Background(), rest, &stderr)
		if code != 64 {
			t.Errorf("cilock -d %q: exit %d, want 64", rest, code)
		}
		msg := stderr.String()
		if !strings.Contains(msg, "-d runs the signing service and takes no subcommand") ||
			!strings.Contains(msg, "`cilock doctor`") {
			t.Errorf("cilock -d %q: stderr %q does not carry the §3.1 refusal", rest, msg)
		}
		if strings.Contains(msg, "cilock daemon") {
			t.Errorf("cilock -d %q: stderr %q points at the hidden daemon group", rest, msg)
		}
		if strings.Contains(msg, "not in this version") {
			t.Errorf("cilock -d %q reached the serve role: %q", rest, msg)
		}
	}
}

// serveSeam records what the serve role handed the listener, and fails the
// test if a refusal case reached it: a refused start binds nothing.
type serveSeam struct {
	called bool
	listen string
}

func (s *serveSeam) start(_ context.Context, listen string, _ io.Writer) error {
	s.called, s.listen = true, listen
	return nil
}

func runServeRole(t *testing.T, opts ServeOptions, env []string, euid int) (*serveSeam, error) {
	t.Helper()
	seam := &serveSeam{}
	err := serveRole(context.Background(), opts, serveProcess{env: env, euid: euid, stderr: io.Discard, serve: seam.start})
	return seam, err
}

// The serve role reads no CILOCK* variable but the two its root-owned unit
// sets (cilock-d.md §3.2): any other one refuses before anything binds, and
// the refusal names the variable, never its value.
func TestServeRoleRefusesCilockEnvironment(t *testing.T) {
	for _, kv := range []string{
		"CILOCK_STATE_DIR=/tmp/elsewhere",
		"CILOCK_DIST_BASE=https://evil.example",
		"CILOCK_EXPERIMENTAL_DAEMON=1",
		"CILOCK_POLICY_HARDENING=warn",
		"CILOCKD_ANYTHING=x",
		"CILOCK=",
	} {
		seam, err := runServeRole(t, ServeOptions{}, []string{"HOME=/home/x", kv}, 1000)
		if err == nil {
			t.Errorf("%s: serve role started", kv)
			continue
		}
		name, value, _ := strings.Cut(kv, "=")
		if !strings.Contains(err.Error(), name) {
			t.Errorf("%s: refusal %q does not name the variable", kv, err)
		}
		if value != "" && len(value) > 2 && strings.Contains(err.Error(), value) {
			t.Errorf("%s: refusal %q echoes the value", kv, err)
		}
		if seam.called {
			t.Errorf("%s: the listener was started before the refusal", kv)
		}
	}
}

// The unit's own two variables are admitted, and CILOCKD_LISTEN reaches the
// listener when --listen is absent; --listen wins over it.
func TestServeRoleAdmitsTheUnitVariables(t *testing.T) {
	env := []string{"PATH=/usr/bin", "CILOCKD_LISTEN=127.0.0.1:7717", installedPlatformEnv + "=https://platform.example"}
	seam, err := runServeRole(t, ServeOptions{}, env, 1000)
	if err != nil {
		t.Fatalf("serve role refused the unit's environment: %v", err)
	}
	if !seam.called || seam.listen != "127.0.0.1:7717" {
		t.Fatalf("listener got %q (called %v), want 127.0.0.1:7717 from CILOCKD_LISTEN", seam.listen, seam.called)
	}
	// cilockd serves only 127.0.0.1:7717, so precedence shows as --listen's
	// valid address winning over a variable that would be refused.
	seam, err = runServeRole(t, ServeOptions{Listen: cilockd.ListenAddr}, []string{"CILOCKD_LISTEN=127.0.0.1:9"}, 1000)
	if err != nil || seam.listen != cilockd.ListenAddr {
		t.Fatalf("--listen did not win over CILOCKD_LISTEN: err %v, listener got %q", err, seam.listen)
	}
}

// The flip (docs/design/planned/cilockd-mcp-socket.md D6): with no --listen
// and no CILOCKD_LISTEN, `cilock -d` serves the owner-only socket exactly as
// --user does, and loopback TCP is only what someone asked for. The start
// line names the open door and, for TCP, what opened it.
func TestFlaglessServeRoleIsTheOwnerSocket(t *testing.T) {
	for name, opts := range map[string]ServeOptions{"flagless": {}, "--user": {User: true}} {
		var log strings.Builder
		seam := &serveSeam{}
		err := serveRole(context.Background(), opts, serveProcess{env: []string{"PATH=/usr/bin"}, euid: 1000, stderr: &log, serve: seam.start})
		if err != nil || !seam.called || seam.listen != "" {
			t.Fatalf("%s: err %v, called %v, listen %q; want the owner socket (empty address)", name, err, seam.called, seam.listen)
		}
		if strings.Contains(log.String(), "loopback TCP") {
			t.Errorf("%s: start log %q announces loopback TCP", name, log.String())
		}
	}
	for name, c := range map[string]struct {
		opts ServeOptions
		env  []string
		why  string
	}{
		"flag": {ServeOptions{Listen: cilockd.ListenAddr}, []string{"CILOCKD_LISTEN=" + cilockd.ListenAddr}, "--listen"},
		"env":  {ServeOptions{}, []string{"CILOCKD_LISTEN=" + cilockd.ListenAddr}, "CILOCKD_LISTEN"},
	} {
		var log strings.Builder
		seam := &serveSeam{}
		err := serveRole(context.Background(), c.opts, serveProcess{env: c.env, euid: 1000, stderr: &log, serve: seam.start})
		if err != nil || seam.listen != cilockd.ListenAddr {
			t.Fatalf("%s: err %v, listen %q; want the opt-in loopback address", name, err, seam.listen)
		}
		line := log.String()
		if strings.Count(line, "loopback TCP") != 1 || !strings.Contains(line, "loopback TCP "+cilockd.ListenAddr+" requested by "+c.why) {
			t.Errorf("%s: start notice %q, want one line naming loopback TCP %s and %s", name, line, cilockd.ListenAddr, c.why)
		}
	}
}

// Serving as root is refused (cilock-d.md §3.3, daemon-serve-as-root): the
// daemon closes uid 0 at accept, and a root daemon would run every live tool
// call as root.
func TestServeRoleRefusesRoot(t *testing.T) {
	seam, err := runServeRole(t, ServeOptions{}, nil, 0)
	if err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("serve as root: err %v, want a refusal naming root", err)
	}
	if seam.called {
		t.Fatal("serve as root started the listener")
	}
}

// --user serves the owner-only socket: the listener gets no TCP address
// (docs/design/planned/cilockd-mcp-socket.md D1).
func TestServeRoleUserServesTheOwnerSocket(t *testing.T) {
	seam, err := runServeRole(t, ServeOptions{User: true}, nil, 1000)
	if err != nil || !seam.called || seam.listen != "" {
		t.Fatalf("--user: err %v, called %v, listen %q; want the owner socket (empty address)", err, seam.called, seam.listen)
	}
}

// --user with a loopback address, from the flag or from the unit's variable,
// is a usage error that starts nothing.
func TestServeRoleUserWithListenIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		opts ServeOptions
		env  []string
	}{
		"flag": {ServeOptions{User: true, Listen: cilockd.ListenAddr}, nil},
		"env":  {ServeOptions{User: true}, []string{"CILOCKD_LISTEN=" + cilockd.ListenAddr}},
	} {
		seam, err := runServeRole(t, c.opts, c.env, 1000)
		if err == nil || !strings.Contains(err.Error(), "--user") {
			t.Errorf("%s: err %v, want a refusal naming --user", name, err)
		}
		if seam.called {
			t.Errorf("%s: --user with a loopback address started a listener", name)
		}
	}
}

// The serve role sets policy hardening to enforce itself, because it skips
// the Cobra PersistentPreRunE that would have (cilock-d.md §3.2 table).
func TestServeRoleEnforcesPolicyHardening(t *testing.T) {
	t.Cleanup(func() { policy.SetHardening(policy.EnforcedHardening()) })
	policy.SetHardening(policy.HardeningOptions{})
	if seam, _ := runServeRole(t, ServeOptions{}, nil, 1000); !seam.called {
		t.Fatal("serve role did not start")
	}
	if got := policy.Hardening(); got != policy.EnforcedHardening() {
		t.Fatalf("policy hardening after serve start = %+v, want enforced", got)
	}
}

// A refusal from the listener (here, a non-loopback --listen) comes back
// before anything binds and carries the catalogued code.
func TestServeRoleNonLoopbackListenIsARefusal(t *testing.T) {
	err := serveRole(context.Background(), ServeOptions{Listen: "0.0.0.0:7717"},
		serveProcess{euid: 1000, stderr: io.Discard, serve: serveListener})
	if err == nil || !strings.Contains(err.Error(), "daemon-listen-not-loopback") {
		t.Fatalf("cilock -d --listen 0.0.0.0:7717: err %v, want daemon-listen-not-loopback", err)
	}
}

// Proof 1 of D0: `cilock run -d . -- true` still means --workingdir. The
// dispatch never selects it, and Cobra parses -d as run's workingdir.
func TestRunDashDStillMeansWorkingdir(t *testing.T) {
	args := []string{"run", "-d", ".", "--", "true"}
	if IsDaemonInvocation(args) {
		t.Fatalf("cilock %q selected the serve role", args)
	}
	root := New()
	cmd, rest, err := root.Find(args)
	if err != nil {
		t.Fatalf("find run: %v", err)
	}
	if cmd.Name() != "run" {
		t.Fatalf("resolved %q, want run", cmd.Name())
	}
	if err := cmd.ParseFlags(rest); err != nil {
		t.Fatalf("parse run flags: %v", err)
	}
	wd, err := cmd.Flags().GetString("workingdir")
	if err != nil {
		t.Fatalf("workingdir flag: %v", err)
	}
	if wd != "." {
		t.Fatalf("run -d . parsed workingdir %q, want \".\"", wd)
	}
	if got := cmd.Flags().Args(); len(got) != 1 || got[0] != "true" {
		t.Fatalf("run -d . -- true left args %q, want [true]", got)
	}
}

// Proof 2 of D0: a persistent -d on the root collides with run's -d shorthand
// and Cobra panics when it merges the flag sets. That is why the serve role is
// dispatched in main() on the exact first token instead of as a root flag.
func TestPersistentDaemonShorthandPanics(t *testing.T) {
	root := New()
	root.PersistentFlags().BoolP("daemon", "d", false, "would-be serve role")
	run, _, err := root.Find([]string{"run"})
	if err != nil {
		t.Fatalf("find run: %v", err)
	}
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("a persistent -d merged into run without a panic; the §3.2 rationale no longer holds")
		}
		if !strings.Contains(strings.ToLower(toString(r)), "shorthand") {
			t.Fatalf("panic %v is not the shorthand collision", r)
		}
	}()
	_ = run.ParseFlags(nil)
}

func toString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case error:
		return s.Error()
	default:
		return ""
	}
}

// A flagless start says so when something holds the port cilockd used to serve,
// because an agent registered against it is sending its token there.
func TestWarnLoopbackHeld(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = ln.Close() }()
	var log strings.Builder
	warnLoopbackHeld(&log, ln.Addr().String())
	if !strings.Contains(log.String(), "no longer serves") || !strings.Contains(log.String(), "`cilock mcp config <client>`") {
		t.Fatalf("log %q", log.String())
	}
	_ = ln.Close()
	log.Reset()
	warnLoopbackHeld(&log, ln.Addr().String())
	if log.Len() != 0 {
		t.Fatalf("a free port was reported: %q", log.String())
	}
}
