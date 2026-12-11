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

package nodesetup

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// serveStopgaps are the hand-written units ALPS 2 runs served the node from
// before setup installed one (#15157). Each listens on the node's socket, so
// one left running fights cilockd-node.service for it.
var serveStopgaps = []string{"cilockd-node-serve.service", "cilock-node-serve.service"}

const systemctl = "systemctl"

// serveRestartOwed records, in root's setup directory, that the node's unit
// changed and the node has not yet restarted onto it. It is written before
// the unit and removed only after a restart succeeds, so a run that fails in
// between leaves the restart owed to the next run.
var serveRestartOwed = filepath.Join(SetupStateDir, "serve-restart-owed")

// serve is the last step: cilockd-node.service runs `cilock node serve` as
// the node account, never root. A stopgap unit is stopped and removed first.
// A unit that changed, or whose restart an earlier run did not finish, is
// reloaded and restarted; otherwise it is only enabled and started, so a
// rerun leaves a running node alone.
func serve(env Env, d Defaults) error {
	h, w := env.Host, env.Out
	unit, err := nodeunit.ServeUnit(d.Platform.Value, NodeStateDir)
	if d.AWSInstanceID != "" { // --tenant-from-ec2-tag: a Pushgate compute workspace
		if err = computeDir(h, d.Agent.Value); err == nil {
			unit, err = nodeunit.ComputeServeUnit(d.Platform.Value, NodeStateDir, d.Agent.Value)
		}
	}
	if err != nil {
		return err
	}
	removed, err := removeStopgaps(h)
	if err != nil {
		return err
	}
	owed, err := oweRestart(h, unit)
	if err != nil {
		return err
	}
	if _, err := writeRootFile(h, nodeunit.ServeUnitPath, unit); err != nil {
		return err
	}
	steps := [][]string{{systemctl, "enable", "--now", nodeunit.ServeUnitName}}
	if owed {
		steps = [][]string{{systemctl, "enable", nodeunit.ServeUnitName}, {systemctl, "restart", nodeunit.ServeUnitName}}
	}
	if owed || removed {
		steps = append([][]string{{systemctl, "daemon-reload"}}, steps...)
	}
	for _, argv := range steps {
		if err := run(h, argv[0], argv[1:]...); err != nil {
			return err
		}
	}
	if owed {
		if err := os.Remove(filepath.Join(h.Root, serveRestartOwed)); err != nil {
			return fmt.Errorf("the node restarted, but %s could not be cleared: %w", serveRestartOwed, err)
		}
	}
	say(w, "  ok   %s serves the node as %s (interim, until cilockd serves the node role)\n", nodeunit.ServeUnitName, nodeunit.NodeUser)
	return nil
}

// computeTmpfiles makes nodeunit.ComputeDir at every boot.
const computeTmpfiles = "/etc/tmpfiles.d/pushgate-compute.conf"

// computeDir makes nodeunit.ComputeDir 2750, owned by the node's account and
// the agent's group, where the node keeps its checkout and only the agent's
// box reads it (C6H-D2). The setgid bit gives the checkout the agent's group,
// so the box can read what cilockd writes there. The compute agent's own
// workspace is all compute's (C6H-D10): setup made it under a parent the
// agent cannot write, so it needs nothing more here.
func computeDir(h nodeinstall.Host, agent string) error {
	u, err := h.LookupUser(agent)
	if err != nil {
		return fmt.Errorf("the compute agent %s: %w", agent, err)
	}
	// The fill's own account (C6H-D16).
	if _, err = h.LookupUser(nodeunit.FillUser); err != nil {
		if err = run(h, "useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--user-group", nodeunit.FillUser); err != nil {
			return err
		}
	}
	// ComputeDir 2751: the agent's group gets in and lists; others (the
	// fill's user) only search, to reach the cache and the fill's
	// directories, never the checkout (0750 inside, C6H-D2).
	lines := fmt.Sprintf("d %s 2751 %s %s -\n", nodeunit.ComputeDir, nodeunit.NodeUser, u.Gid) +
		fmt.Sprintf("d %s 2750 %s %s -\n", nodeunit.FillDir, nodeunit.NodeUser, nodeunit.FillUser) +
		// The fill's result names the launch's cache: the fill writes it, and
		// cilockd alone reads it, through the group (setgid).
		fmt.Sprintf("d %s 2750 %s %s -\n", nodeunit.FillOutDir, nodeunit.FillUser, nodeunit.NodeUser) +
		// The parent of every launch's cache (C6H-D18): the fill's, setgid to
		// the agent's group, so a launch's cache, once the fill verified it
		// and gave its group read, is the agent's to read and no one else's.
		// The group searches it and never lists it: a box reaches only the
		// cache its plan names (128 random bits), never another launch's
		// that a failed clean left.
		fmt.Sprintf("d %s 2710 %s %s -\n", nodeunit.ComputeModCacheDir, nodeunit.FillUser, u.Gid)
	if _, err = writeRootFile(h, computeTmpfiles, lines); err != nil {
		return err
	}
	// The fill's unit is install's (with the template, before the polkit rule).
	return run(h, "systemd-tmpfiles", "--create", computeTmpfiles)
}

// oweRestart reports whether the node must restart onto unit: it differs from
// the unit on disk, or an earlier run changed it and did not restart. A new
// debt is recorded before the unit is written.
func oweRestart(h nodeinstall.Host, unit string) (bool, error) {
	marker := filepath.Join(h.Root, serveRestartOwed)
	b, err := os.ReadFile(filepath.Join(h.Root, nodeunit.ServeUnitPath)) // #nosec G304 -- a fixed unit path under the host root
	if err == nil && bytes.Equal(b, []byte(unit)) {
		_, err := os.Stat(marker)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	if err := rootOnly(h, SetupStateDir); err != nil {
		return false, fmt.Errorf("refusing to record the node's restart: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		return false, err
	}
	return true, os.WriteFile(marker, nil, 0o600)
}

// removeStopgaps stops, disables and deletes each stopgap unit systemd runs
// as `cilock node serve`. A unit under one of those names that runs anything
// else is not setup's to delete: it refuses, and nothing is started.
func removeStopgaps(h nodeinstall.Host) (bool, error) {
	removed := false
	for _, name := range serveStopgaps {
		p := filepath.Join("/etc/systemd/system", name)
		_, err := os.Lstat(filepath.Join(h.Root, p))
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			return removed, fmt.Errorf("reading %s: %w", p, err)
		}
		if why := servesTheNode(h, name, p); why != "" {
			return removed, fmt.Errorf("%s exists but %s, so setup will not remove it; move it aside, then run cilock node setup again", p, why)
		}
		if err := run(h, systemctl, "disable", "--now", name); err != nil {
			return removed, err
		}
		if err := os.Remove(filepath.Join(h.Root, p)); err != nil {
			return removed, fmt.Errorf("removing %s: %w", p, err)
		}
		removed = true
	}
	return removed, nil
}

// servesTheNode asks systemd what the unit at p runs, since one ExecStart
// line of the file is not the command: a later empty ExecStart= resets it, and
// a drop-in or a higher-priority fragment replaces it. The unit qualifies only
// when systemd loaded it from p, current, with no drop-ins, and runs exactly
// one command, `cilock node serve`. It returns why not, or "".
func servesTheNode(h nodeinstall.Host, name, p string) string {
	out, err := h.Run(systemctl, "show", "--property=FragmentPath,DropInPaths,NeedDaemonReload,ExecStart", name)
	if err != nil {
		return "systemd could not say what it runs"
	}
	props, argvs := map[string]string{}, 0
	var argv []string
	exe := ""
	s := bufio.NewScanner(bytes.NewReader(out))
	for s.Scan() {
		k, v, _ := strings.Cut(s.Text(), "=")
		props[k] = v
		if k != "ExecStart" {
			continue
		}
		parts := strings.Split(v, "argv[]=")
		for i := 1; i < len(parts); i++ {
			argvs++
			argv = strings.Fields(strings.SplitN(parts[i], " ; ", 2)[0])
			// path= is what systemd executes; argv[0] is only what the
			// process is told (ExecStart=@path name ... sets them apart).
			exe = ""
			if j := strings.LastIndex(parts[i-1], "{ path="); j >= 0 {
				exe = strings.SplitN(parts[i-1][j+len("{ path="):], " ; ", 2)[0]
			}
		}
	}
	switch {
	case props["FragmentPath"] != p:
		return "systemd does not load it from there"
	case props["DropInPaths"] != "":
		return "drop-ins change it"
	case props["NeedDaemonReload"] != "no":
		return "systemd has not loaded its current contents"
	case argvs != 1 || len(argv) < 3 || exe != argv[0] || filepath.Base(argv[0]) != "cilock" || argv[1] != "node" || argv[2] != "serve":
		return "it does not run cilock node serve alone"
	}
	return ""
}

// writeRootFile puts content at p (0644, root's) unless it is already there,
// and reports whether it wrote. The directory must be one only root can
// change, and the file goes in by rename, so a reader never sees half of it.
func writeRootFile(h nodeinstall.Host, p, content string) (bool, error) {
	full := filepath.Join(h.Root, p)
	if b, err := os.ReadFile(full); err == nil && bytes.Equal(b, []byte(content)) { // #nosec G304 -- a fixed path under the host root
		return false, nil
	}
	if err := rootOnly(h, filepath.Dir(p)); err != nil {
		return false, fmt.Errorf("refusing to write %s: %w", p, err)
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil { // #nosec G301 -- /etc directories are world-readable
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(full), "."+filepath.Base(full)+".*")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // a no-op once renamed
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), full)
}
