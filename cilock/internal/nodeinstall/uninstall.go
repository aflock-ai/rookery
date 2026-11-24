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

package nodeinstall

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// The node's state beside the boundary. cilock node setup makes these; install does not.
const (
	// NodeStateDir holds node.json (this TPM's key blobs) and agent/agent-credentials.json.
	NodeStateDir = "/var/lib/cilockd/node"
	// NodeRuntimeDir is the node's runtime directory.
	NodeRuntimeDir = "/run/cilockd"
	// SetupStateDir is root's own 0700 directory for cilock node setup: the open approval
	// request and root's copy of the redeemed principal wait here between runs.
	SetupStateDir = "/var/lib/cilockd-setup"
	// HandoffDir is where setup stages the principal for the node account. Setup removes it
	// after the hand-off; a setup that failed part-way can leave it.
	HandoffDir    = "/var/lib/cilockd-handoff"
	nodeConfigDir = "/etc/cilockd"
	nodesPage     = "/settings/directory?tab=organization#nodes"
	rmRF          = "rm -rf "
)

// Leftover is one thing uninstall did not remove and the root command that removes it.
type Leftover struct {
	What    string
	Command string
	Note    string
}

type agentRef struct{ name, workspace string }

// enabledAgents names each agent with a drop-in, and its workspace when the drop-in is exactly
// what enable-agent writes. A directory named for no valid agent account was not written by
// enable-agent, and its name is not echoed into a printed command.
func (h Host) enabledAgents() ([]agentRef, error) {
	dirs, err := filepath.Glob(h.path("/etc/systemd/system/cilock-agent@*.service.d"))
	if err != nil {
		return nil, err
	}
	agents := make([]agentRef, 0, len(dirs))
	for _, d := range dirs {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(d), "cilock-agent@"), ".service.d")
		if _, err := nodeunit.UnitName(name); err != nil {
			continue
		}
		agents = append(agents, agentRef{name: name, workspace: h.dropInWorkspace(name)})
	}
	return agents, nil
}

func (h Host) dropInWorkspace(name string) string {
	p, err := nodeunit.DropInPath(name)
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(h.path(p)) // #nosec G304 -- the drop-in path nodeunit names for a valid user
	if err != nil {
		return ""
	}
	spec, err := nodeunit.ParseDropIn(b)
	if err != nil || spec.User != name {
		return ""
	}
	return spec.Workspace
}

// stateLeft removes (purge) or lists the node's state directories, then lists every account,
// workspace and agent drop-in still there. Only purgeRecorded deletes an account or workspace,
// and only one install or setup recorded making.
// With shared, DaemonUnit runs as the node's account and from the node's binary, so both stay.
func (h Host) stateLeft(agents []agentRef, purge, shared bool) ([]Leftover, error) {
	left := make([]Leftover, 0, 8+len(agents)*3)
	for _, d := range []Leftover{
		{What: NodeStateDir, Note: "node.json holds this TPM's key blobs; agent/ holds the agent's credentials"},
		{What: NodeRuntimeDir, Note: "the node's runtime directory"},
		{What: nodeunit.LaunchDir, Note: "launch directories, cleared at reboot"},
		{What: nodeConfigDir, Note: "the node's egress allowlists"},
		{What: SetupStateDir, Note: "setup's approval request and root's copy of the node's principal"},
		{What: HandoffDir, Note: "the principal setup stages for the node; a failed setup can leave it"},
	} {
		l, err := h.dirLeft(d, purge)
		if err != nil {
			return nil, err
		}
		left = append(left, l...)
	}
	if shared {
		left = append(left, Leftover{What: nodeunit.ShimPath, Note: DaemonUnit + " runs it; it goes with that unit"})
		for _, l := range h.accountLeft(nodeunit.NodeUser, "") {
			left = append(left, Leftover{What: l.What, Note: DaemonUnit + " runs as it too, so --purge keeps it"})
		}
	} else {
		left = append(left, h.accountLeft(nodeunit.NodeUser, "made by cilock node install")...)
	}
	left = append(left, h.accountLeft(nodeunit.NoAgentUser, "made by cilock node install")...)
	for _, ag := range agents {
		left = append(left, h.accountLeft(ag.name, "agent account")...)
		left = append(left, h.workspaceLeft(ag.workspace)...)
		left = append(left, dropInLeft(ag))
	}
	return left, nil
}

func (h Host) dirLeft(d Leftover, purge bool) ([]Leftover, error) {
	if _, err := os.Lstat(h.path(d.What)); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if purge {
		return nil, os.RemoveAll(h.path(d.What))
	}
	d.Command = rmRF + d.What
	return []Leftover{d}, nil
}

// accountLeft lists an account that exists. An account that cannot be looked up is listed too:
// "could not read" is never "not there".
func (h Host) accountLeft(name, note string) []Leftover {
	_, err := h.LookupUser(name)
	var unknown user.UnknownUserError
	switch {
	case errors.As(err, &unknown):
		return nil
	case err != nil:
		note = "could not look the account up (" + err.Error() + ")"
	}
	return []Leftover{{What: "account " + name, Command: "userdel " + name, Note: note + "; --purge deletes an account only if cilock node recorded making it"}}
}

// agentDropIn is the drop-in directory and tmpfiles entry enable-agent writes for name, which
// enabledAgents has already checked is a valid agent account name.
func agentDropIn(name string) (string, string) {
	p, _ := nodeunit.DropInPath(name)
	return filepath.Dir(p), "/etc/tmpfiles.d/cilock-agent-" + name + ".conf"
}

func dropInLeft(ag agentRef) Leftover {
	dir, conf := agentDropIn(ag.name)
	return Leftover{What: dir, Command: rmRF + dir + " " + conf,
		Note: "agent drop-in; without the template it launches nothing, and a reinstall enables " + ag.name + " again"}
}

// workspaceLeft lists a workspace that is still there. Uninstall never removes one.
func (h Host) workspaceLeft(ws string) []Leftover {
	if ws == "" {
		return nil
	}
	entries, err := os.ReadDir(h.path(ws))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return []Leftover{{What: ws, Command: rmRF + ws, Note: "agent workspace; could not read it (" + err.Error() + ")"}}
	case len(entries) == 0:
		return []Leftover{{What: ws, Command: "rmdir " + ws, Note: "agent workspace, empty"}}
	}
	return []Leftover{{What: ws, Command: rmRF + ws, Note: fmt.Sprintf("agent workspace with content (%d entries); uninstall never removes it", len(entries))}}
}

func report(w io.Writer, left []Leftover, purge bool) {
	say(w, "cilock node uninstall: removed the polkit rule and the template\n")
	if purge {
		say(w, "--purge: removed the node's state directories and the accounts and workspaces cilock node recorded making\n")
	}
	if len(left) == 0 {
		say(w, "Nothing else of the node is left on this host.\n")
	} else {
		say(w, "Left on this host, each with the root command that removes it:\n")
		for _, l := range left {
			say(w, "  %-28s %-34s # %s\n", l.What, l.Command, l.Note)
		}
		if !purge {
			say(w, "Rerun with --purge to remove the node's state and what cilock node recorded making; anything else is only listed.\n")
		}
	}
	say(w, "This TPM's registration on the platform still exists: uninstall never calls the platform.\n")
	say(w, "Revoke it on the Nodes page: <platform>%s\n", nodesPage)
}

// say writes one line of the report. It is for a person at a terminal; a failed write leaves
// nothing to recover, so it is not an error.
func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

// purgeRecorded deletes each workspace and account install and setup recorded making, but only
// while it still matches the record: a workspace still a directory owned by the recorded uid, an
// account still with the recorded uid and home. One that no longer matches is kept and listed.
// Each entry leaves the record as it is settled, so a run that fails part-way resumes there. A
// record it cannot trust deletes nothing.
// With keepNode it keeps the node's account and its record, because DaemonUnit runs as it.
func (h Host) purgeRecorded(keepNode bool) ([]Leftover, error) {
	c, err := h.loadCreated()
	if err != nil {
		return nil, fmt.Errorf("--purge deletes nothing it cannot prove cilock node made: %w", err)
	}
	var kept []Leftover
	for _, ws := range slices.Clone(c.Workspaces) {
		l, err := h.purgeWorkspace(ws)
		if err != nil {
			return nil, err
		}
		kept = append(kept, l...)
		c.Workspaces = slices.DeleteFunc(c.Workspaces, func(w CreatedWorkspace) bool { return w == ws })
		if err := h.writeCreated(c); err != nil {
			return nil, err
		}
	}
	for _, a := range slices.Clone(c.Accounts) {
		if keepNode && a.Name == nodeunit.NodeUser {
			continue // stateLeft lists it; the record stays for a purge after DaemonUnit is gone
		}
		l, err := h.purgeAccount(a)
		if err != nil {
			return nil, err
		}
		kept = append(kept, l...)
		c.Accounts = slices.DeleteFunc(c.Accounts, func(x CreatedAccount) bool { return x == a })
		if err := h.writeCreated(c); err != nil {
			return nil, err
		}
	}
	return kept, nil
}

func (h Host) purgeWorkspace(ws CreatedWorkspace) ([]Leftover, error) {
	full := h.path(ws.Path)
	fi, err := os.Lstat(full)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}
	// RemoveAll resolves the path again. Below its start it walks with O_NOFOLLOW, but an ancestor
	// someone else can change could become a symlink in between and send root's delete elsewhere.
	chainErr := h.rootChain(ws.Path)
	if chainErr != nil || !fi.IsDir() {
		return []Leftover{{What: ws.Path, Command: rmRF + ws.Path,
			Note: fmt.Sprintf("kept by --purge: not a directory under directories only root can change (%v)", chainErr)}}, nil
	}
	owner, oerr := h.OwnerOf(full)
	if fi.Mode()&os.ModeSymlink != 0 || oerr != nil || fmt.Sprint(owner) != ws.UID {
		return []Leftover{{What: ws.Path, Command: rmRF + ws.Path,
			Note: fmt.Sprintf("kept by --purge: no longer the directory setup made for uid %s (owner %d, %v)", ws.UID, owner, oerr)}}, nil
	}
	return nil, os.RemoveAll(full)
}

func (h Host) purgeAccount(a CreatedAccount) ([]Leftover, error) {
	u, err := h.LookupUser(a.Name)
	var unknown user.UnknownUserError
	switch {
	case errors.As(err, &unknown): // gone, maybe by an earlier purge that stopped before its home or drop-in
	case err != nil:
		return nil, fmt.Errorf("--purge: looking up %s: %w", a.Name, err)
	case u.Uid != a.UID || u.HomeDir != a.Home:
		return []Leftover{{What: "account " + a.Name, Command: "userdel " + a.Name,
			Note: fmt.Sprintf("kept by --purge: uid %s home %s, recorded uid %s home %s", u.Uid, u.HomeDir, a.UID, a.Home)}}, nil
	default:
		if unit, uerr := nodeunit.UnitName(a.Name); uerr == nil {
			_, _ = h.Run(systemctlBin, "stop", unit) // not running is fine; userdel refuses survivors
		}
		if err = h.run("userdel", a.Name); err != nil {
			return nil, err
		}
	}
	// Each step after userdel is safe to repeat, so a rerun finishes what a failure left. The home
	// is removed here rather than by userdel --remove, which can delete the account and then fail
	// on the home, leaving a rerun nothing to go on.
	var kept []Leftover
	if a.RemoveHome && a.Home == "/home/"+a.Name {
		if kept, err = h.purgeWorkspace(CreatedWorkspace{Path: a.Home, UID: a.UID}); err != nil {
			return nil, err
		}
	}
	return kept, h.removeDropIn(a.Name)
}

// removeDropIn removes an agent account's drop-in; the install accounts have none.
func (h Host) removeDropIn(name string) error {
	if _, err := nodeunit.UnitName(name); err == nil {
		dir, conf := agentDropIn(name)
		for _, p := range []string{dir, conf} {
			if err := os.RemoveAll(h.path(p)); err != nil {
				return err
			}
		}
	}
	return nil
}

// dedupe keeps the first line for each thing, so a reason purge kept it wins over the plain listing.
func dedupe(first, rest []Leftover) []Leftover {
	left := make([]Leftover, 0, len(first)+len(rest))
	left = append(append(left, first...), rest...)
	seen := map[string]bool{}
	return slices.DeleteFunc(left, func(l Leftover) bool {
		dup := seen[l.What]
		seen[l.What] = true
		return dup
	})
}
