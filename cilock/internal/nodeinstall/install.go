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

// Package nodeinstall puts the ALPS 2 launch boundary on a Linux host: accounts, the root-owned
// cilock the unit runs, cilock-agent@.service, drop-ins, and the polkit rule that lets cilockd
// start those instances and nothing else (docs/design/planned/alps2-linux-v5.md §5.2, §5.3).
package nodeinstall

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// PolkitRulePath sorts before distribution rules, so this rule is consulted
// first; it only ever answers YES or NOT_HANDLED.
const PolkitRulePath = "/etc/polkit-1/rules.d/50-cilockd.rules"

// PolkitRule authorises org.freedesktop.systemd1.manage-units for the
// cilockd account on cilock-agent@<name>.service only. systemd passes "unit" and "verb"
// for StartUnit, StopUnit, KillUnit, ResetFailedUnit and Unit.Ref (src/core/dbus-unit.c,
// dbus-util.c at v255.4). Ref only keeps an instance loaded while the node's bus connection
// holds it, so the exit of an agent that ended 0 can still be read (#15243); Unref needs no
// authorisation and no details for StartTransientUnit on v255 and v256 (src/core/dbus.c,
// details=NULL), so a transient unit never matches. From v257 a transient unit carries its
// name; one named like an instance is refused because the template gives that name a
// fragment, which is why install writes this rule last and uninstall removes it first, after
// stopping the node. SetUnitProperties ("set-property") and restart are not among the verbs.
const PolkitRule = `// cilock node: lets cilockd start, stop, kill and hold cilock-agent@<name>.service
// instances and nothing else. Installed by "cilock node install"; do not edit.
polkit.addRule(function(action, subject) {
    if (action.id !== "org.freedesktop.systemd1.manage-units" || subject.user !== "cilockd") {
        return polkit.Result.NOT_HANDLED;
    }
    var unit = action.lookup("unit");
    var verb = action.lookup("verb");
    if (typeof unit === "string" && /^cilock-agent@[a-z_][a-z0-9_-]{0,31}\.service$/.test(unit) &&
        (verb === "start" || verb === "stop" || verb === "kill" || verb === "reset-failed" || verb === "ref")) {
        return polkit.Result.YES;
    }
    return polkit.Result.NOT_HANDLED;
});
`

const tmpfilesNode = "/etc/tmpfiles.d/cilockd-node.conf"

// Host is the machine install acts on. Root prefixes every path, so tests can use a temp dir.
type Host struct {
	Root       string
	Euid       int
	Self       string
	Run        func(name string, args ...string) ([]byte, error)
	LookupUser func(name string) (*user.User, error)
	UserGroups func(u *user.User) ([]string, error)
	OwnerOf    func(path string) (int, error)
	DeviceOf   func(path string) (Device, error)
}

// DefaultHost acts on this machine.
func DefaultHost() (Host, error) {
	self, err := os.Executable()
	if err != nil {
		return Host{}, err
	}
	return Host{
		Root: "/", Euid: os.Geteuid(), Self: self,
		Run: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).CombinedOutput() // #nosec G204 -- fixed argv from this package, no shell
		},
		LookupUser: user.Lookup,
		UserGroups: defaultUserGroups,
		OwnerOf:    defaultOwnerOf,
		DeviceOf:   defaultDeviceOf,
	}, nil
}

func (h Host) path(p string) string { return filepath.Join(h.Root, p) }

func (h Host) run(name string, args ...string) error {
	if out, err := h.Run(name, args...); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (h Host) daemonReload() error { return h.run(systemctlBin, "daemon-reload") }

// stopNode kills every node-user process and proves none is left: polkit drops a deleted rule
// asynchronously, and on systemd 257 its grant for cilock-agent@x.service also admits
// StartTransientUnit once the template is gone. With no process of that uid, nothing can.
func (h Host) stopNode() error {
	var unknown user.UnknownUserError
	if _, err := h.LookupUser(nodeunit.NodeUser); errors.As(err, &unknown) {
		return nil
	} else if err != nil {
		return err
	}
	_, _ = h.Run("pkill", "-KILL", "-u", nodeunit.NodeUser) // exit 1 is "none matched"
	out, err := h.Run("pgrep", "-u", nodeunit.NodeUser)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return nil
	}
	return fmt.Errorf("%s still has processes or pgrep failed (%v): %s", nodeunit.NodeUser, err, strings.TrimSpace(string(out)))
}

// removeServeUnit stops and deletes the node's interim serve unit (setup
// installs it) before the node's processes are killed, so systemd cannot
// restart node serve from a binary uninstall then removes.
func (h Host) removeServeUnit() error {
	if _, err := os.Lstat(h.path(nodeunit.ServeUnitPath)); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := h.run(systemctlBin, "disable", "--now", nodeunit.ServeUnitName); err != nil {
		return err
	}
	return os.Remove(h.path(nodeunit.ServeUnitPath))
}

func (h Host) preflight() error {
	if h.Euid != 0 {
		return errors.New("cilock node install and enable-agent must run as root")
	}
	// systemd-detect-virt --container prints "none" and exits 1 outside one.
	out, _ := h.Run("systemd-detect-virt", "--container")
	if v := strings.TrimSpace(string(out)); v != "none" {
		return fmt.Errorf("refusing to install inside a container (%q): the boundary needs the host's systemd", v)
	}
	if fi, err := os.Stat(h.path("/run/systemd/system")); err != nil || !fi.IsDir() {
		return errors.New("systemd is not the running init (no /run/systemd/system)")
	}
	return nil
}

// writeFile replaces path atomically (fsynced temp file, renamed over a symlink, not its target).
func (h Host) writeFile(p string, data []byte, mode os.FileMode) error {
	full := h.path(p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil { // #nosec G301 -- /etc and /usr/libexec dirs are world-readable
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(full), ".cilockd-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // a no-op once renamed
	werr := writeSynced(tmp, data, mode)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	return os.Rename(tmp.Name(), full)
}

func writeSynced(f *os.File, data []byte, mode os.FileMode) error {
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	return f.Sync()
}

func (h Host) ensureSystemUser(name string) error {
	_, err := h.LookupUser(name)
	var unknown user.UnknownUserError
	switch {
	case err == nil:
		return nil
	case !errors.As(err, &unknown):
		return fmt.Errorf("looking up %s: %w", name, err)
	}
	if err := h.run("useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", name); err != nil {
		return err
	}
	return RecordAccount(h, name, false)
}

// Install writes accounts, binary and template first and the polkit rule last: safe at every step.
func Install(h Host) error {
	if err := h.preflight(); err != nil {
		return err
	}
	for _, name := range []string{nodeunit.NoAgentUser, nodeunit.NodeUser} {
		if err := h.ensureSystemUser(name); err != nil {
			return err
		}
	}
	// Enroll, status and serve open the TPM as the node account (#15156).
	if err := h.grantTPM(); err != nil {
		return err
	}
	bin, err := os.ReadFile(h.Self) // #nosec G304 -- the running cilock binary
	if err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		data string
		mode os.FileMode
	}{
		{nodeunit.ShimPath, string(bin), 0o755},
		{nodeunit.TemplatePath, nodeunit.Template, 0o644},
		{tmpfilesNode, "d " + nodeunit.LaunchDir + " 0755 root root -\n", 0o644},
	} {
		if err := h.writeFile(f.path, []byte(f.data), f.mode); err != nil {
			return fmt.Errorf("writing %s: %w", f.path, err)
		}
	}
	if err := h.run("systemd-tmpfiles", "--create", tmpfilesNode); err != nil {
		return err
	}
	if err := h.writeFile(PolkitRulePath, []byte(PolkitRule), 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", PolkitRulePath, err)
	}
	return h.daemonReload()
}

// Uninstall stops the node, removes the polkit rule before anything it guards, then the template
// and binary, and reports what is left (uninstall.go). Only with purge does it remove the node's
// state directories and the accounts and workspaces install and setup recorded making
// (created.go), each only while it still matches its record; anything else is listed.
func Uninstall(h Host, w io.Writer, purge bool) error {
	if h.Euid != 0 {
		return errors.New("cilock node uninstall must run as root")
	}
	if err := h.removeServeUnit(); err != nil {
		return err
	}
	if err := h.stopNode(); err != nil {
		return err
	}
	if err := os.Remove(h.path(PolkitRulePath)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", PolkitRulePath, err)
	}
	// The agent drop-ins stay: without the template and the rule they launch nothing, and they
	// are the root-owned record of which agents exist, which purge needs on a later run.
	for _, p := range []string{nodeunit.TemplatePath, tmpfilesNode, nodeunit.ShimPath} {
		if err := os.RemoveAll(h.path(p)); err != nil {
			return err
		}
	}
	var kept []Leftover
	if purge {
		var err error
		if kept, err = h.purgeRecorded(); err != nil {
			return err
		}
	}
	agents, err := h.enabledAgents()
	if err != nil {
		return err
	}
	left, err := h.stateLeft(agents, purge)
	if err != nil {
		return err
	}
	left = dedupe(kept, left)
	if err := h.daemonReload(); err != nil {
		return err
	}
	report(w, left, purge)
	return nil
}
