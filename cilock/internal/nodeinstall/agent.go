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
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

const minAgentUID = 1000 // below it are system accounts

// Membership in any of these reaches root or other data past the unit (D4).
var privilegedGroups = map[string]bool{
	"root": true, "sudo": true, "admin": true, "wheel": true, "adm": true, "docker": true,
	"lxd": true, "libvirt": true, "kvm": true, "disk": true, "shadow": true, "tss": true,
	"systemd-journal": true, nodeunit.NodeUser: true,
}

func defaultUserGroups(u *user.User) ([]string, error) {
	ids, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		g, err := user.LookupGroupId(id)
		if err != nil {
			return nil, err
		}
		names = append(names, g.Name)
	}
	return names, nil
}

// defaultOwnerOf is the uid owning p itself (Lstat), not a symlink target.
func defaultOwnerOf(p string) (int, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return -1, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, errors.New("no owner in stat")
	}
	return int(st.Uid), nil
}

// EnableAgent writes the drop-in that makes cilock-agent@<user>.service run
// as user in workspace. The account must be dedicated and unprivileged (D4)
// and the workspace a real directory the agent alone can write.
func EnableAgent(h Host, spec nodeunit.AgentSpec) error {
	if h.Euid != 0 {
		return errors.New("cilock node enable-agent must run as root")
	}
	dropin, err := nodeunit.RenderDropIn(spec)
	if err != nil {
		return err
	}
	u, uid, err := h.dedicatedAccount(spec.User)
	if err != nil {
		return err
	}
	if err := h.agentWorkspace(spec.Workspace, uid); err != nil {
		return err
	}
	path, _ := nodeunit.DropInPath(spec.User)
	if err := h.writeFile(path, []byte(dropin), 0o644); err != nil {
		return err
	}
	tmpfiles := "/etc/tmpfiles.d/cilock-agent-" + spec.User + ".conf"
	line := fmt.Sprintf("d %s/%s 0750 %s %s -\n", nodeunit.LaunchDir, spec.User, nodeunit.NodeUser, u.Gid)
	if err := h.writeFile(tmpfiles, []byte(line), 0o644); err != nil {
		return err
	}
	if err := h.run("systemd-tmpfiles", "--create", tmpfiles); err != nil {
		return err
	}
	return h.daemonReload()
}

func (h Host) dedicatedAccount(name string) (*user.User, int, error) {
	u, err := h.LookupUser(name)
	if err != nil {
		return nil, 0, fmt.Errorf("agent account %s: %w", name, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid < minAgentUID {
		return nil, 0, fmt.Errorf("agent account %s has uid %s: want a dedicated account with uid >= %d", name, u.Uid, minAgentUID)
	}
	groups, err := h.UserGroups(u)
	if err != nil {
		return nil, 0, fmt.Errorf("agent account %s groups: %w", name, err)
	}
	for _, g := range groups {
		if privilegedGroups[g] {
			return nil, 0, fmt.Errorf("agent account %s is in group %s, which reaches outside the unit", name, g)
		}
	}
	return u, uid, nil
}

func (h Host) agentWorkspace(workspace string, uid int) error {
	ws := h.path(workspace)
	fi, err := os.Lstat(ws)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("workspace %s: want an existing directory, not a symlink", workspace)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("workspace %s is writable by group or others (%v)", workspace, fi.Mode().Perm())
	}
	if owner, err := h.OwnerOf(ws); err != nil || owner != uid {
		return fmt.Errorf("workspace %s: want owner uid %d", workspace, uid)
	}
	return nil
}
