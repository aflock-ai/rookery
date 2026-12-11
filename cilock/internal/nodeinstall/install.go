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
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// PolkitRulePath sorts before distribution rules, so this rule is consulted
// first; it only ever answers YES or NOT_HANDLED.
const PolkitRulePath = "/etc/polkit-1/rules.d/50-cilockd.rules"

// PolkitRule authorises org.freedesktop.systemd1.manage-units for the
// cilockd account on cilock-agent@<name>.service, and start and stop on
// pushgate-fill.service, the compute module-cache fill (pushgate-compute/c6h.md
// C6H-D16), whose unit file is root's, so a transient unit of that name is
// refused as an instance's is. systemd passes "unit" and "verb"
// for StartUnit, StopUnit, KillUnit, ResetFailedUnit and Unit.Ref (src/core/dbus-unit.c,
// dbus-util.c at v255.4). Ref only keeps an instance loaded while the node's bus connection
// holds it, so the exit of an agent that ended 0 can still be read (#15243); Unref needs no
// authorisation and no details for StartTransientUnit on v255 and v256 (src/core/dbus.c,
// details=NULL), so a transient unit never matches. From v257 a transient unit carries its
// name; one named like an instance is refused because the template gives that name a
// fragment, which is why install writes this rule last and uninstall removes it first, after
// stopping the node. SetUnitProperties ("set-property") and restart are not among the verbs.
const PolkitRule = `// cilock node: lets cilockd start, stop, kill and hold cilock-agent@<name>.service
// instances, and start and stop pushgate-fill.service, and nothing else. Installed by "cilock node install"; do not edit.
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
    if (unit === "pushgate-fill.service" && (verb === "start" || verb === "stop")) {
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

// DaemonUnit is cilockd.service. The node is one of its roles and shares its account with the
// others (alps2-contract A1, A2), so uninstall never kills by uid, which would take every other
// role with it: it removes the node's files and restarts this unit (#15222).
const DaemonUnit = "cilockd.service"

// daemonUnitDirs are the unit directories systemd reads, runtime and transient units included.
var daemonUnitDirs = []string{
	"/etc/systemd/system", "/run/systemd/transient", "/run/systemd/system",
	"/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
}

// daemon reports whether DaemonUnit may be installed and whether it runs. It is absent only with
// no unit file in any unit directory and systemd answering LoadState=not-found and
// ActiveState=inactive: a unit whose file was deleted keeps running as not-found. An answer
// systemd did not give cleanly is an error, so uninstall changes nothing on a guess.
func (h Host) daemon() (present, running bool, err error) {
	out, err := h.Run(systemctlBin, "show", "--property=LoadState", "--property=ActiveState", "--property=FragmentPath", "--", DaemonUnit)
	if err != nil {
		return false, false, fmt.Errorf("asking systemd for %s: %w: %s", DaemonUnit, err, strings.TrimSpace(string(out)))
	}
	state := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			state[k] = v
		}
	}
	load, active := state["LoadState"], state["ActiveState"]
	if load == "" || active == "" {
		return false, false, fmt.Errorf("systemd did not say where %s stands: %q", DaemonUnit, strings.TrimSpace(string(out)))
	}
	running = slices.Contains([]string{"active", "activating", "reloading", "refreshing"}, active)
	if err = h.restartable(running, load, state["FragmentPath"]); err != nil {
		return false, false, err
	}
	present = load != "not-found" || active != "inactive"
	for _, dir := range daemonUnitDirs {
		if _, err := os.Lstat(h.path(filepath.Join(dir, DaemonUnit))); err == nil {
			present = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, false, err
		}
	}
	return present, running, nil
}

// restartable refuses a running DaemonUnit that uninstall could not restart last, from the unit
// file systemd loaded it from: a masked one (FragmentPath=/dev/null), which systemd refuses to
// restart, or one whose file is gone (not-found, or deleted since the last daemon-reload).
func (h Host) restartable(running bool, load, frag string) error {
	if !running {
		return nil
	}
	if load == "masked" || frag == "/dev/null" {
		return fmt.Errorf("%s is masked but still runs, so systemd would refuse to restart it after uninstall; run systemctl unmask %s, then cilock node uninstall", DaemonUnit, DaemonUnit)
	}
	if _, err := os.Stat(h.path(frag)); frag == "" || err != nil {
		return fmt.Errorf("%s runs without a unit file systemd can restart it from (%q); restore its unit, then run cilock node uninstall", DaemonUnit, frag)
	}
	return nil
}

// removeRule removes the polkit rule and returns once polkit has dropped it. The probe needs the
// template, so with the template already gone it is skipped only if the rule is too: an earlier
// run removes the template only after polkit refused (a later --purge depends on this). A rule
// without its template could not be proved dropped, so it is left in place and every run refuses
// until install restores the template.
func (h Host) removeRule() error {
	template, err := pathExists(h.path(nodeunit.TemplatePath))
	if err != nil {
		return err
	}
	rule, err := pathExists(h.path(PolkitRulePath))
	switch {
	case err != nil:
		return err
	case !template && rule:
		return fmt.Errorf("%s is there without %s, so polkit could not be shown to drop it; uninstall left it, run cilock node install, then uninstall", PolkitRulePath, nodeunit.TemplatePath)
	}
	if err = os.Remove(h.path(PolkitRulePath)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", PolkitRulePath, err)
	}
	if !template {
		return nil
	}
	return h.awaitRevoked()
}

// pathExists reports whether path exists; any error but "no such file" is returned.
func pathExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// revokeTries and revokeWait bound how long uninstall waits for polkit to drop the rule.
var revokeTries, revokeWait = 50, 200 * time.Millisecond

// awaitRevoked returns once polkit refuses cilockd the stop of probeUnit, which only the rule
// granted. polkit drops a deleted rule asynchronously, and on systemd 257 a grant that outlives
// the template also admits StartTransientUnit by the template's name, as root; so the template
// stays until the grant is gone. The probe reaches polkit because the template still gives the
// instance a unit (doctor.go). Only polkit's refusal of that exact call counts: a grant, a bus
// error or "not loaded" proves nothing, and after the bound uninstall fails closed.
func (h Host) awaitRevoked() error {
	var unknown user.UnknownUserError
	if _, err := h.LookupUser(nodeunit.NodeUser); errors.As(err, &unknown) {
		return nil // no account, nothing polkit could grant it
	} else if err != nil {
		return err
	}
	p := job("stop", probeUnit)
	var last string
	for i := 0; i < revokeTries; i++ {
		if i > 0 {
			time.Sleep(revokeWait)
		}
		line, err := asNode(h, p.argv...)
		if why, ok := strings.CutPrefix(line, p.refused); err != nil && ok && (why == interactive || why == accessDenied) {
			return nil
		}
		last = line
	}
	return fmt.Errorf("polkit has not refused cilockd %s since the rule was removed (last answer %q); the template and binary are kept, run cilock node uninstall again",
		strings.Join(p.argv, " "), last)
}

// removeServeUnit stops and deletes the node's interim serve unit (setup
// installs it) before the rule goes, so systemd cannot restart node serve
// from a binary uninstall then removes.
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
		// The fill's unit goes in with the template, before the rule that
		// lets cilockd start it, on every node: polkit grants by name, and
		// only a fragment of that name keeps a transient unit called
		// pushgate-fill.service (which would run as root) from being started.
		// Without its account, on a node setup never made a compute
		// workspace, it starts nothing.
		{nodeunit.FillUnitPath, nodeunit.FillUnit, 0o644},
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

// Uninstall removes the polkit rule, waits until polkit has dropped it, removes the template and,
// unless DaemonUnit runs it, the binary, and restarts a running DaemonUnit so its other roles
// come back without the node; it signals no process. It reports what is left (uninstall.go).
// Only with purge does it remove the node's state directories and the accounts and workspaces
// install and setup recorded making (created.go), each only while it still matches its record,
// and never the account DaemonUnit runs as; anything else is listed.
func Uninstall(h Host, w io.Writer, purge bool) error {
	if h.Euid != 0 {
		return errors.New("cilock node uninstall must run as root")
	}
	shared, running, err := h.daemon()
	if err != nil {
		return err
	}
	if err = h.removeServeUnit(); err != nil {
		return err
	}
	if err = h.removeRule(); err != nil {
		return err
	}
	// The agent drop-ins stay: without the template and the rule they launch nothing, and they
	// are the root-owned record of which agents exist, which purge needs on a later run.
	gone := []string{nodeunit.TemplatePath, nodeunit.FillUnitPath, tmpfilesNode}
	if !shared {
		gone = append(gone, nodeunit.ShimPath)
	}
	for _, p := range gone {
		if err = os.RemoveAll(h.path(p)); err != nil {
			return err
		}
	}
	var kept []Leftover
	if purge {
		if kept, err = h.purgeRecorded(shared); err != nil {
			return err
		}
	}
	agents, err := h.enabledAgents()
	if err != nil {
		return err
	}
	left, err := h.stateLeft(agents, purge, shared)
	if err != nil {
		return err
	}
	left = dedupe(kept, left)
	if err := h.daemonReload(); err != nil {
		return err
	}
	if running {
		if err := h.run(systemctlBin, "restart", "--", DaemonUnit); err != nil {
			return fmt.Errorf("the node is removed, but %s did not restart and its other roles may be down; run systemctl restart %s: %w", DaemonUnit, DaemonUnit, err)
		}
	}
	report(w, left, purge)
	return nil
}
