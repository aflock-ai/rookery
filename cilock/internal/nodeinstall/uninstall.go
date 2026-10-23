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
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// The node's state beside the boundary. cilock node setup makes these; install does not.
const (
	// NodeStateDir holds node.json (this TPM's key blobs) and agent/agent-credentials.json.
	NodeStateDir = "/var/lib/cilock-node"
	// NodeRuntimeDir is the node's runtime directory.
	NodeRuntimeDir = "/run/cilock-node"
	nodeConfigDir  = "/etc/cilock-node"
	nodesPage      = "/settings/directory?tab=organization#nodes"
	rmRF           = "rm -rf "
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
// workspace and agent drop-in. No form of uninstall deletes an account, a workspace or a
// drop-in: an account's shape does not say who made it, and the drop-ins are the record of
// which agents this node enabled.
func (h Host) stateLeft(agents []agentRef, purge bool) ([]Leftover, error) {
	left := make([]Leftover, 0, 6+len(agents)*3)
	for _, d := range []Leftover{
		{What: NodeStateDir, Note: "node.json holds this TPM's key blobs; agent/ holds the agent's credentials"},
		{What: NodeRuntimeDir, Note: "the node's runtime directory"},
		{What: nodeunit.LaunchDir, Note: "launch directories, cleared at reboot"},
		{What: nodeConfigDir, Note: "the node's egress allowlists"},
	} {
		l, err := h.dirLeft(d, purge)
		if err != nil {
			return nil, err
		}
		left = append(left, l...)
	}
	for _, name := range []string{nodeunit.NodeUser, nodeunit.NoAgentUser} {
		left = append(left, h.accountLeft(name, "made by cilock node install")...)
	}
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
	return []Leftover{{What: "account " + name, Command: "userdel " + name, Note: note + "; uninstall never deletes an account"}}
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
	say(w, "cilock node uninstall: removed the polkit rule, the template and the binary\n")
	if purge {
		say(w, "--purge: removed the node's state directories\n")
	}
	if len(left) == 0 {
		say(w, "Nothing else of the node is left on this host.\n")
	} else {
		say(w, "Left on this host, each with the root command that removes it:\n")
		for _, l := range left {
			say(w, "  %-28s %-34s # %s\n", l.What, l.Command, l.Note)
		}
		if !purge {
			say(w, "Rerun with --purge to remove the node's state directories; accounts, workspaces and agent drop-ins are only listed.\n")
		}
	}
	say(w, "This TPM's registration on the platform still exists: uninstall never calls the platform.\n")
	say(w, "Revoke it on the Nodes page: <platform>%s\n", nodesPage)
}

// say writes one line of the report. It is for a person at a terminal; a failed write leaves
// nothing to recover, so it is not an error.
func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
