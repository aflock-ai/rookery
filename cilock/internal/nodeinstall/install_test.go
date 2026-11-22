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
	f := &fakeHost{output: map[string]string{"systemd-detect-virt": "none\n"}, failed: map[string]bool{"systemd-detect-virt": true, "pgrep": true}} // pgrep exit 1: no node process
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

// The rule names one action, one account, the template's instances and five verbs, no others.
func TestPolkitRuleIsScopedToTheTemplateAndTheNode(t *testing.T) {
	for _, want := range []string{
		`action.id !== "org.freedesktop.systemd1.manage-units"`,
		`subject.user !== "cilockd"`,
		`/^cilock-agent@[a-z_][a-z0-9_-]{0,31}\.service$/.test(unit)`,
		`typeof unit === "string"`,
		`verb === "start" || verb === "stop" || verb === "kill" || verb === "reset-failed" || verb === "ref"`,
	} {
		require.Contains(t, PolkitRule, want)
	}
	require.Equal(t, 2, strings.Count(PolkitRule, "polkit.Result.NOT_HANDLED"))
	require.Equal(t, 1, strings.Count(PolkitRule, "polkit.Result.YES"))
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
		// CreatedPath (#15109) keeps its old name until its move is migrated: hosts installed
		// before R1 already hold a record there, which uninstall must still find.
		if p != filepath.Join(f.Root, CreatedPath) {
			require.NotContains(t, p, oldNodeName)
		}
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

// polkit drops a deleted rule asynchronously, so no node process may live through teardown.
func TestUninstallRemovesNothingWhileANodeProcessSurvives(t *testing.T) {
	f := newFake(t)
	f.failed["pgrep"] = false // a node process survives
	require.NoError(t, Install(f.Host))
	f.LookupUser = func(string) (*user.User, error) { return &user.User{Uid: "998"}, nil }
	f.calls = nil
	require.ErrorContains(t, Uninstall(f.Host, io.Discard, false), "still has processes") // pgrep found one
	_, err := os.Stat(filepath.Join(f.Root, PolkitRulePath))
	require.NoError(t, err, "nothing is removed while a node process lives")
	require.Equal(t, []string{"pkill -KILL -u cilockd", "pgrep -u cilockd"}, f.calls)

	f.failed["pgrep"] = true // exit 1: none left
	require.NoError(t, Uninstall(f.Host, io.Discard, false))
	_, err = os.Stat(filepath.Join(f.Root, nodeunit.TemplatePath))
	require.True(t, os.IsNotExist(err))
}

// Uninstall stops cilockd-node.service and removes it before it kills the
// node account's processes, so systemd cannot restart node serve from a
// binary uninstall is about to delete (#15157).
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
	require.Less(t, stop, slices.Index(f.calls, "pkill -KILL -u "+nodeunit.NodeUser))

	f.calls = nil
	require.NoError(t, Uninstall(f.Host, io.Discard, false))
	require.NotContains(t, f.calls, "systemctl disable --now "+nodeunit.ServeUnitName, "a host without the unit is not asked to stop it")
}
