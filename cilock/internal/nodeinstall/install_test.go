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

// jade:ring local

package nodeinstall

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeapprove"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

type fakeHost struct {
	Host
	calls  []string
	output map[string]string // first argv word -> combined output
	failed map[string]bool   // first argv word -> exit non-zero
	byArgv map[string]reply  // whole argv -> answer, ahead of output and failed
	users  map[string]*user.User
	groups map[string][]string // account -> supplementary groups usermod gave it
	tpm    *Device             // what DeviceOf reports for /dev/tpmrm0; nil is "no such file"
	tpmErr error               // a stat failure that is not "no such file"

	// answer is asked after byArgv; false falls through to output and failed.
	answer func(argv string) (reply, bool)
}

func newFake(t *testing.T) *fakeHost {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755))
	self := filepath.Join(t.TempDir(), "cilock")
	require.NoError(t, os.WriteFile(self, []byte("binary"), 0o755))
	f := &fakeHost{output: map[string]string{"systemd-detect-virt": "none\n"}, failed: map[string]bool{"systemd-detect-virt": true}}
	// No cilockd.service, and polkit refuses cilockd as it does once the node's rule is gone;
	// doctor tests set their own answers.
	f.byArgv = map[string]reply{daemonShow: {out: "LoadState=not-found\nActiveState=inactive\n"}}
	f.output["runuser"], f.failed["runuser"] = revokedAnswer, true
	f.users = map[string]*user.User{"agent1": {Uid: "1500", Gid: "1500", Username: "agent1"}}
	f.groups = map[string][]string{}
	f.tpm = &Device{Char: true, UID: 0, GID: 113, Group: "tss", Perm: 0o660}
	f.Host = Host{
		Root: root, Euid: 0, Self: self,
		Run: func(name string, args ...string) ([]byte, error) {
			argv := strings.Join(append([]string{name}, args...), " ")
			f.calls = append(f.calls, argv)
			var err error
			r, ok := f.byArgv[argv]
			if !ok && f.answer != nil {
				r, ok = f.answer(argv)
			}
			if ok {
				if r.fail {
					err = exec.Command("false").Run()
				}
				return []byte(r.out), err
			}
			if f.failed[name] {
				err = exec.Command("false").Run() // a real exit status 1
			} else {
				f.accounts(name, args)
			}
			return []byte(f.output[name]), err
		},
		LookupUser: func(name string) (*user.User, error) {
			if u, ok := f.users[name]; ok {
				return u, nil
			}
			return nil, user.UnknownUserError(name)
		},
		OwnerOf:    func(string) (int, error) { return 0, nil },
		UserGroups: func(u *user.User) ([]string, error) { return f.groups[u.Username], nil },
		DeviceOf: func(p string) (Device, error) {
			switch {
			case p != filepath.Join(root, TPMDevice):
				return Device{}, fmt.Errorf("unexpected device %s", p)
			case f.tpmErr != nil:
				return Device{}, f.tpmErr
			case f.tpm == nil:
				return Device{}, &os.PathError{Op: "stat", Path: p, Err: os.ErrNotExist}
			}
			return *f.tpm, nil
		},
	}
	return f
}

// reply is one command's combined output and whether it exited non-zero.
type reply struct {
	out  string
	fail bool
}

// accounts makes useradd add the account and userdel remove it, as the real tools do.
func (f *fakeHost) accounts(name string, args []string) {
	n := args[len(args)-1]
	switch name {
	case "useradd":
		home := "/home/" + n
		if slices.Contains(args, "--no-create-home") {
			home = "/nonexistent"
		}
		f.users[n] = &user.User{Username: n, Uid: strconv.Itoa(990 + len(f.users)), HomeDir: home}
		if slices.Contains(args, "--create-home") {
			_ = os.MkdirAll(filepath.Join(f.Root, home), 0o750)
		}
	case "userdel":
		delete(f.users, n)
	case "usermod":
		if len(args) == 4 && args[0] == "--append" && args[1] == "--groups" {
			f.groups[n] = append(f.groups[n], args[2])
		}
	}
}

func (f *fakeHost) read(t *testing.T, path string) (string, os.FileMode) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.Root, path))
	require.NoError(t, err, path)
	fi, err := os.Stat(filepath.Join(f.Root, path))
	require.NoError(t, err)
	return string(b), fi.Mode().Perm()
}

func TestInstallWritesTheBoundaryFilesAndAccounts(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	tmpl, mode := f.read(t, nodeunit.TemplatePath)
	require.Equal(t, nodeunit.Template, tmpl)
	require.Equal(t, os.FileMode(0o644), mode)
	rule, _ := f.read(t, PolkitRulePath)
	require.Equal(t, PolkitRule, rule)
	bin, mode := f.read(t, nodeunit.ShimPath)
	require.Equal(t, "binary", bin)
	require.Equal(t, os.FileMode(0o755), mode)
	tmpfiles, _ := f.read(t, "/etc/tmpfiles.d/cilockd-node.conf")
	require.Equal(t, "d /run/cilock-launch 0755 root root -\n", tmpfiles)
	require.Contains(t, f.calls, "useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin cilock-noagent")
	require.Contains(t, f.calls, "useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin cilockd")
	require.Equal(t, "systemctl daemon-reload", f.calls[len(f.calls)-1])
}

// The rule is written only after the template exists: on systemd 257+ a transient unit named
// like an instance is refused only because the template gives that name a fragment.
func TestInstallWritesThePolkitRuleLastAndUninstallRemovesItFirst(t *testing.T) {
	f := newFake(t)
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "etc/systemd"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.Root, "etc/systemd/system"), nil, 0o644)) // blocks the template
	require.Error(t, Install(f.Host))
	_, err := os.Stat(filepath.Join(f.Root, PolkitRulePath))
	require.True(t, os.IsNotExist(err), "rule written although the template was not")

	f = newFake(t)
	require.NoError(t, Install(f.Host))
	rule := filepath.Join(f.Root, PolkitRulePath)
	require.NoError(t, os.Remove(rule))
	require.NoError(t, os.MkdirAll(filepath.Join(rule, "x"), 0o755)) // removal of the rule fails
	require.Error(t, Uninstall(f.Host, io.Discard, false))
	_, err = os.Stat(filepath.Join(f.Root, nodeunit.TemplatePath))
	require.NoError(t, err, "template removed while the rule may still be live")

	f = newFake(t)
	require.NoError(t, Install(f.Host))
	require.NoError(t, Uninstall(f.Host, io.Discard, false))
	for _, p := range []string{PolkitRulePath, nodeunit.TemplatePath, nodeunit.ShimPath} {
		_, err := os.Stat(filepath.Join(f.Root, p))
		require.True(t, os.IsNotExist(err), p)
	}
}

func TestInstallRefusesNonRootContainersAndNoSystemd(t *testing.T) {
	f := newFake(t)
	f.Euid = 1000
	require.ErrorContains(t, Install(f.Host), "root")

	f = newFake(t)
	f.output["systemd-detect-virt"] = "docker\n"
	f.failed["systemd-detect-virt"] = false
	require.ErrorContains(t, Install(f.Host), "container")

	f = newFake(t)
	require.NoError(t, os.RemoveAll(filepath.Join(f.Root, "run/systemd/system")))
	require.ErrorContains(t, Install(f.Host), "systemd")

	f = newFake(t)
	f.LookupUser = func(string) (*user.User, error) { return nil, errors.New("nss down") }
	require.ErrorContains(t, Install(f.Host), "nss down")
}

// The rule names one action, one account, the template's instances and five verbs, and the
// compute fill's one unit with start and stop (c6h.md C6H-D16), no others.
func TestPolkitRuleIsScopedToTheTemplateAndTheNode(t *testing.T) {
	for _, want := range []string{
		`action.id !== "org.freedesktop.systemd1.manage-units"`,
		`subject.user !== "cilockd"`,
		`/^cilock-agent@[a-z_][a-z0-9_-]{0,31}\.service$/.test(unit)`,
		`typeof unit === "string"`,
		`verb === "start" || verb === "stop" || verb === "kill" || verb === "reset-failed" || verb === "ref"`,
		`unit === "pushgate-fill.service" && (verb === "start" || verb === "stop")`,
	} {
		require.Contains(t, PolkitRule, want)
	}
	require.Equal(t, 2, strings.Count(PolkitRule, "polkit.Result.NOT_HANDLED"))
	require.Equal(t, 2, strings.Count(PolkitRule, "polkit.Result.YES"))
	require.NotContains(t, PolkitRule, "set-property")
	require.NotContains(t, PolkitRule, "restart")
	require.NotContains(t, PolkitRule, "isInGroup")
}

// oldNodeName is the account and path stem the node used before R1 (#15085)
// moved it into cilockd's. Nothing tagged ever spoke it.
const oldNodeName = "cilock-node"

// The rule lets cilockd drive agent units and hands every other subject,
// cilock-node included, back as NOT_HANDLED: its one YES sits behind the
// cilockd check, and the old name appears nowhere in it.
func TestPolkitRuleRefusesTheOldNodeAccount(t *testing.T) {
	require.Equal(t, "cilockd", nodeunit.NodeUser)
	yes := strings.Index(PolkitRule, "polkit.Result.YES")
	guard := strings.Index(PolkitRule, `subject.user !== "cilockd"`)
	require.True(t, guard >= 0 && guard < yes, "the cilockd check comes before the only YES")
	require.NotContains(t, PolkitRule, oldNodeName)
	require.NotContains(t, PolkitRulePath, oldNodeName)
}

// R1 renamed the node's account and paths, not its protocol. The device-flow
// client_id and the self-read proof's JWT typ are wire names the platform
// matches exactly, so a rename sweep must leave them as they are.
func TestR1KeepsTheNodeProtocolNames(t *testing.T) {
	require.Equal(t, "cilock-node", nodeapprove.ClientID)
	require.Equal(t, "cilock-node-self-read+jwt", nodeevidence.NodeProofTyp)
}

// Every file install writes, every unit template and the drop-in name the
// node by its cilockd names only.
func TestNothingRenderedNamesTheOldNodeAccount(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	var written int
	require.NoError(t, filepath.WalkDir(f.Root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		require.NotContains(t, p, oldNodeName)
		b, err := os.ReadFile(p) // #nosec G304 -- the test's own temp root
		require.NoError(t, err)
		require.NotContains(t, string(b), oldNodeName, p)
		written++
		return nil
	}))
	require.GreaterOrEqual(t, written, 4, "template, shim, tmpfiles and polkit rule")
	dropin, err := nodeunit.RenderDropIn(nodeunit.AgentSpec{User: "agent1", Workspace: "/srv/agents/agent1"})
	require.NoError(t, err)
	for name, text := range map[string]string{
		"template": nodeunit.Template, "template v2": nodeunit.AgentTemplateV2,
		"egress socket": nodeunit.EgressSocketTemplate, "egress service": nodeunit.EgressServiceTemplate,
		"drop-in": dropin, "polkit rule": PolkitRule,
	} {
		require.NotContains(t, text, oldNodeName, name)
	}
	for _, p := range []string{nodeunit.ShimPath, NodeStateDir, NodeRuntimeDir, nodeConfigDir, tmpfilesNode} {
		require.NotContains(t, p, oldNodeName)
	}
}

const (
	daemonShow     = "systemctl show --property=LoadState --property=ActiveState --property=FragmentPath -- " + DaemonUnit
	revokeProbeCmd = "runuser -u cilockd -- systemctl --no-ask-password stop -- cilock-agent@cilockd.service"
	revokedAnswer  = "Failed to stop cilock-agent@cilockd.service: Interactive authentication required.\n"
)

// daemonHost is an installed node beside a cilockd.service in the given ActiveState.
func daemonHost(t *testing.T, active string) *fakeHost {
	t.Helper()
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	f.mkfile(t, "/etc/systemd/system/"+DaemonUnit, "[Service]\nUser=cilockd\nExecStart="+nodeunit.ShimPath+" daemon\n")
	f.byArgv[daemonShow] = reply{out: "LoadState=loaded\nActiveState=" + active + "\nFragmentPath=/etc/systemd/system/" + DaemonUnit + "\n"}
	f.calls = nil
	return f
}

// The node shares cilockd with cilockd.service's other roles (A1, A2, #15222). Uninstall
// signals no process: it removes the rule, waits for polkit to refuse cilockd before the
// template goes, keeps the binary the daemon runs, and restarts the daemon last.
func TestUninstallRestartsTheDaemonAndSignalsNothing(t *testing.T) {
	f := daemonHost(t, "active")
	run, probed := f.Run, 0
	f.Run = func(name string, args ...string) ([]byte, error) {
		if strings.Join(append([]string{name}, args...), " ") == revokeProbeCmd {
			probed++
			require.False(t, f.exists(PolkitRulePath), "probed before the rule was removed")
			require.True(t, f.exists(nodeunit.TemplatePath), "template removed before polkit refused")
		}
		return run(name, args...)
	}
	var out strings.Builder
	require.NoError(t, Uninstall(f.Host, &out, false))
	require.Equal(t, 1, probed)
	for _, c := range f.calls {
		w := strings.Fields(c)
		require.NotContains(t, []string{"pkill", "pgrep", "kill", "killall"}, w[0], "uninstall signalled processes: %s", c)
		require.False(t, slices.Contains(w, "kill"), "uninstall signalled processes: %s", c)
	}
	require.Equal(t, "systemctl restart -- "+DaemonUnit, f.calls[len(f.calls)-1], f.calls)
	require.False(t, f.exists(PolkitRulePath))
	require.False(t, f.exists(nodeunit.TemplatePath))
	require.True(t, f.exists(nodeunit.ShimPath), DaemonUnit+" still runs the binary")
	lineWith(t, out.String(), nodeunit.ShimPath, DaemonUnit)
}

// A daemon that is installed but not running is not started.
func TestUninstallStartsNoDaemonThatWasNotRunning(t *testing.T) {
	f := daemonHost(t, "inactive")
	require.NoError(t, Uninstall(f.Host, io.Discard, false))
	for _, c := range f.calls {
		require.False(t, strings.HasPrefix(c, "systemctl restart") || strings.HasPrefix(c, "systemctl start"), c)
	}
	require.True(t, f.exists(nodeunit.ShimPath))
}

// While polkit still grants cilockd, or answers with anything but its refusal, the template and
// binary stay: on systemd 257 a lingering grant admits a transient root unit by the template's
// name once the template is gone. Uninstall gives up after a bounded wait and says why.
func TestUninstallFailsClosedWhilePolkitStillGrants(t *testing.T) {
	for name, answer := range map[string]reply{
		"granted":    {},
		"bus error":  {out: "Failed to connect to bus: No such file or directory\n", fail: true},
		"not loaded": {out: "Failed to stop cilock-agent@cilockd.service: Unit cilock-agent@cilockd.service not loaded.\n", fail: true},
		"other unit": {out: "Failed to stop x.service: Interactive authentication required.\n", fail: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := daemonHost(t, "active")
			f.byArgv[revokeProbeCmd] = answer
			tries, wait := revokeTries, revokeWait
			revokeTries, revokeWait = 3, 0
			t.Cleanup(func() { revokeTries, revokeWait = tries, wait })
			err := Uninstall(f.Host, io.Discard, false)
			require.ErrorContains(t, err, "polkit has not refused cilockd")
			require.ErrorContains(t, err, "run cilock node uninstall again")
			require.False(t, f.exists(PolkitRulePath))
			require.True(t, f.exists(nodeunit.TemplatePath))
			require.True(t, f.exists(nodeunit.ShimPath))
			var probes int
			for _, c := range f.calls {
				if c == revokeProbeCmd {
					probes++
				}
				require.False(t, strings.HasPrefix(c, "systemctl restart"), c)
			}
			require.Equal(t, 3, probes)
		})
	}
}

// A plain uninstall then --purge: the second run has no template to probe with, and the first
// removed it only after polkit refused, so the purge goes ahead. A rule left without its
// template cannot be proved dropped, so that fails closed.
func TestUninstallThenPurgeNeedsNoSecondProbe(t *testing.T) {
	f := daemonHost(t, "active")
	require.NoError(t, Uninstall(f.Host, io.Discard, false))
	f.byArgv[revokeProbeCmd] = reply{out: "Failed to stop cilock-agent@cilockd.service: Unit cilock-agent@cilockd.service not loaded.\n", fail: true}
	f.mkfile(t, NodeStateDir+"/node.json", "{}")
	f.calls = nil
	require.NoError(t, Uninstall(f.Host, io.Discard, true))
	require.NotContains(t, f.calls, revokeProbeCmd)
	require.False(t, f.exists(NodeStateDir))
	require.Contains(t, f.calls, "userdel "+nodeunit.NoAgentUser)

	f.mkfile(t, PolkitRulePath, PolkitRule)
	for range 2 { // a retry refuses too: the rule is left, never taken as dropped
		require.ErrorContains(t, Uninstall(f.Host, io.Discard, true), "could not be shown to drop it")
		require.True(t, f.exists(PolkitRulePath))
	}
}

// Uninstall touches nothing unless systemd says cleanly where cilockd.service stands.
func TestUninstallRefusesWhenSystemdCannotSayWhereTheDaemonIs(t *testing.T) {
	for name, answer := range map[string]reply{
		"failed":  {out: "Failed to connect to bus\n", fail: true},
		"garbled": {out: "LoadState=not-found\n"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			require.NoError(t, Install(f.Host))
			f.byArgv[daemonShow] = answer
			f.calls = nil
			require.ErrorContains(t, Uninstall(f.Host, io.Discard, false), DaemonUnit)
			require.Equal(t, []string{daemonShow}, f.calls)
			require.True(t, f.exists(PolkitRulePath))
		})
	}
}

// A running unit whose file was deleted (not-found, or since the last daemon-reload) cannot be
// restarted, so uninstall refuses; a unit file systemd has not loaded keeps the binary and the account.
func TestUninstallTreatsAnyTraceOfTheDaemonAsPresent(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	for _, show := range []string{
		"LoadState=not-found\nActiveState=active\nFragmentPath=\n",
		"LoadState=loaded\nActiveState=active\nFragmentPath=/etc/systemd/system/" + DaemonUnit + "\n", // file deleted since daemon-reload
	} {
		f.byArgv[daemonShow] = reply{out: show}
		f.calls = nil
		require.ErrorContains(t, Uninstall(f.Host, io.Discard, false), "restore its unit")
		require.Equal(t, []string{daemonShow}, f.calls)
		require.True(t, f.exists(PolkitRulePath))
	}

	f = newFake(t)
	require.NoError(t, Install(f.Host))
	f.mkfile(t, "/run/systemd/transient/"+DaemonUnit, "[Service]\n")
	require.NoError(t, Uninstall(f.Host, io.Discard, true))
	require.True(t, f.exists(nodeunit.ShimPath))
	require.NotContains(t, f.calls, "userdel "+nodeunit.NodeUser)
}

// A masked unit that still runs cannot be restarted (FragmentPath=/dev/null), so uninstall refuses
// before it changes anything.
func TestUninstallRefusesAMaskedRunningDaemon(t *testing.T) {
	f := daemonHost(t, "active")
	f.byArgv[daemonShow] = reply{out: "LoadState=masked\nActiveState=active\nFragmentPath=/dev/null\n"}
	err := Uninstall(f.Host, io.Discard, false)
	require.ErrorContains(t, err, "masked")
	require.ErrorContains(t, err, "systemctl unmask "+DaemonUnit)
	require.Equal(t, []string{daemonShow}, f.calls)
	require.True(t, f.exists(PolkitRulePath))
}

// The node is gone by the time the restart runs; a failed restart says so and names the command.
func TestUninstallNamesTheRestartWhenItFails(t *testing.T) {
	f := daemonHost(t, "active")
	f.byArgv["systemctl restart -- "+DaemonUnit] = reply{out: "Job failed\n", fail: true}
	err := Uninstall(f.Host, io.Discard, false)
	require.ErrorContains(t, err, "the node is removed")
	require.ErrorContains(t, err, "run systemctl restart "+DaemonUnit)
	require.False(t, f.exists(PolkitRulePath))
}

// --purge deletes the accounts install recorded making, but not the one cilockd.service runs as.
func TestPurgeKeepsTheAccountTheDaemonRunsAs(t *testing.T) {
	f := daemonHost(t, "active")
	var out strings.Builder
	require.NoError(t, Uninstall(f.Host, &out, true))
	require.NotContains(t, f.calls, "userdel "+nodeunit.NodeUser)
	require.Contains(t, f.calls, "userdel "+nodeunit.NoAgentUser, "the account only the node used still goes")
	lineWith(t, out.String(), "account "+nodeunit.NodeUser, DaemonUnit)
}

// Uninstall stops cilockd-node.service and removes it before it removes the
// rule, so systemd cannot restart node serve from a binary uninstall is about
// to delete (#15157).
func TestUninstallStopsAndRemovesTheServeUnitFirst(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	unit := filepath.Join(f.Root, nodeunit.ServeUnitPath)
	require.NoError(t, os.WriteFile(unit, []byte("[Service]\n"), 0o644))
	f.calls = nil
	require.NoError(t, Uninstall(f.Host, io.Discard, false))
	_, err := os.Stat(unit)
	require.True(t, os.IsNotExist(err), "the serve unit is still installed")
	stop := slices.Index(f.calls, "systemctl disable --now "+nodeunit.ServeUnitName)
	require.NotEqual(t, -1, stop, f.calls)
	require.Less(t, stop, slices.Index(f.calls, revokeProbeCmd))

	f.calls = nil
	require.NoError(t, Uninstall(f.Host, io.Discard, false))
	require.NotContains(t, f.calls, "systemctl disable --now "+nodeunit.ServeUnitName, "a host without the unit is not asked to stop it")
}
