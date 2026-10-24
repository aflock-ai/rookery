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

// `cilock node enable-agent <user>` on macOS as data: the root step that
// installs one agent's box (docs/design/planned/macos-es-observer.md section
// 13 (a), PR 5c). cilockd never runs as root (A2), so this is the only place
// a box is installed. No build tag, like DarwinInstallPlan.

import (
	"fmt"
	"path"
	"strconv"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// darwinFirstUserID is the first uid macOS gives a person's account; below it
// are system and role accounts, which own things a box must not reach.
const darwinFirstUserID = 501

// darwinStaffGID is every person's primary group on a Mac. A box directory
// grouped by it would open to every local user.
const darwinStaffGID = 20

// rootWheel is the owner of every root-only directory the macOS plans make.
const rootWheel = "root:wheel"

// darwinDaemonGroup is the group that can write /var/run (gid 1).
const darwinDaemonGroup = "daemon"

// darwinPrivilegedGroups reach root, other users' processes, raw devices or
// the node itself (the Linux list's role, nodeinstall's privilegedGroups).
var darwinPrivilegedGroups = map[string]bool{
	"wheel": true, "admin": true, darwinDaemonGroup: true, "kmem": true, "sys": true, "tty": true,
	"operator": true, "procview": true, "procmod": true, "_developer": true, "_lpadmin": true,
	"com.apple.access_ssh": true, "com.apple.access_screensharing": true, DarwinServiceUser: true,
}

// DarwinAgent is the agent account as `dscl` and `id -Gn` report it: the
// caller reads it, the plan judges it.
type DarwinAgent struct {
	Name   string
	UID    int
	GID    int
	Groups []string // every group name, the primary one included
}

func (a DarwinAgent) check(nodeUID int) error {
	if a.UID < darwinFirstUserID || a.UID == nodeUID {
		return fmt.Errorf("agent account %s has uid %d: want a dedicated account with uid >= %d", a.Name, a.UID, darwinFirstUserID)
	}
	if a.GID <= 0 || a.GID == darwinStaffGID || a.GID == nodeUID {
		return fmt.Errorf("agent account %s has primary gid %d: want a group of its own, not staff, wheel or the node's", a.Name, a.GID)
	}
	for _, g := range a.Groups {
		if darwinPrivilegedGroups[g] {
			return fmt.Errorf("agent account %s is in group %s, which reaches outside the box", a.Name, g)
		}
	}
	return nil
}

// DarwinEnableAgentPlan installs a's box: the root-owned box directory, the
// agent's directory inside it (the node's, grouped by the agent, for the
// report socket), the LaunchDaemon, and its bootstrap. nodeUID is
// _cilockd's uid from install.json; launchd gives it the start socket.
// loaded says launchd already has the job (read before planning), which is
// booted out first so the new plist is the one launchd reads.
//
// The observer's directory is checked root-only first: enabling an agent
// before the observer is installed refuses, and nobody but root can swap the
// observer launchd will exec as the box's first process.
func DarwinEnableAgentPlan(a DarwinAgent, nodeUID int, loaded bool) ([]Step, error) {
	if nodeUID < darwinRoleIDMin || nodeUID > darwinRoleIDMax {
		return nil, fmt.Errorf("cilockd: node uid %d is outside %d-%d", nodeUID, darwinRoleIDMin, darwinRoleIDMax)
	}
	plist, err := nodeunit.RenderBoxPlist(a.Name, nodeUID)
	if err != nil {
		return nil, err
	}
	if err := a.check(nodeUID); err != nil {
		return nil, err
	}
	label, _ := nodeunit.BoxLabel(a.Name)
	plistPath, _ := nodeunit.BoxPlistPath(a.Name)
	agentDir, _ := nodeunit.BoxAgentDir(a.Name)
	steps := []Step{
		{SafeDir: path.Dir(plistPath)},
		{SafeDir: path.Dir(nodeunit.DarwinObserverPath)},
		{SafeDir: path.Dir(nodeunit.DarwinShimPath)},
		{SafeDir: "/private/var/db"},
		{Dir: &Node{Path: nodeunit.DarwinBoxDir, Owner: rootWheel, Mode: 0o755}},
		{Dir: &Node{Path: agentDir, Owner: DarwinServiceUser + ":" + strconv.Itoa(a.GID), Mode: 0o750}},
	}
	if loaded {
		steps = append(steps, run("/bin/launchctl", "bootout", "system/"+label))
	}
	return append(steps,
		Step{Write: &Write{Path: plistPath, Mode: 0o644, Content: []byte(plist)}},
		run("/bin/launchctl", "bootstrap", "system", plistPath),
	), nil
}
