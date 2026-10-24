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

// The macOS install and uninstall as data (docs/design/cilockd/macos.md
// §3.2), on the shared steps of install_plan.go. No build tag: the plan is
// tested on every host; only executing it needs a Mac and root. Paths are
// joined with path, never filepath: these are macOS paths on every host.

import (
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// Refusal codes the macOS installer emits (catalogued in internal/cilockd/catalog).
const (
	CodeInstallNotRoot         = "daemon-install-needs-admin"
	CodeInstallAccountConflict = "daemon-install-account-conflict"
)

// The role-account range (cilockd.md §11.1: UID 450 to 499 with a paired group).
const (
	darwinRoleIDMin = 450
	darwinRoleIDMax = 499
)

func run(argv ...string) Step { return Step{Argv: argv} }

// darwinSafeParents are the parents of everything install writes as root.
// /var is a root-owned symlink to /private/var, and the ancestor check
// refuses a symlink, so the /var parents are named by their real path.
var darwinSafeParents = []string{
	path.Dir(DarwinBinaryDir),
	path.Dir(LaunchdPlistPath),
	path.Dir(path.Dir(DarwinInstallRecord)),
	"/private/var/db",
	"/private/var/log",
}

// darwinDirs are the directories install creates, parents first. None sits
// inside another that _cilockd owns, and each is applied as a Dir step, which
// never follows a link (install_plan.go), so a symlink _cilockd plants where
// one belongs is refused instead of handing root's chown to its target.
var darwinDirs = []Node{
	{Path: DarwinBinaryDir, Owner: rootWheel, Mode: 0o755},
	{Path: DarwinStateDir, Owner: DarwinServiceUser + ":" + DarwinServiceUser, Mode: 0o711},
	{Path: DarwinPublicDir, Owner: DarwinServiceUser + ":" + DarwinServiceUser, Mode: 0o755},
	// root-owned: the job writes through the file launchd opens for it and
	// never needs to create or replace an entry here.
	{Path: DarwinLogDir, Owner: "root:admin", Mode: 0o750},
	{Path: "/Library/Preferences/" + LaunchdLabel, Owner: rootWheel, Mode: 0o755},
}

// installRecord is install.json (cilockd.md §2.2 layout table): the listener,
// the role ids, the label, and the unsigned-release label (macos.md §1.1).
type installRecord struct {
	Listen   string `json:"listen"`
	User     string `json:"user"`
	UID      int    `json:"uid"`
	GID      int    `json:"gid"`
	Label    string `json:"label"`
	Binary   string `json:"binary"`
	Codesign string `json:"codesign"`
}

// DarwinInstallPlan is the ordered install. id is the role account's uid and
// gid (DarwinRoleID chooses it); newAccount is false when a matching account
// already exists and is reused, which skips creating its records and ids but
// still re-asserts its group, shell, home, password and visibility; source is
// the cilock binary to install.
func DarwinInstallPlan(id int, newAccount bool, source string) ([]Step, error) {
	if id < darwinRoleIDMin || id > darwinRoleIDMax {
		return nil, fmt.Errorf("cilockd: role id %d is outside %d-%d", id, darwinRoleIDMin, darwinRoleIDMax)
	}
	if !strings.HasPrefix(source, "/") {
		return nil, fmt.Errorf("cilockd: install source %q is not an absolute path", source)
	}
	n := strconv.Itoa(id)
	g, u := "/Groups/"+DarwinServiceUser, "/Users/"+DarwinServiceUser
	// Every parent is checked root-only before anything changes, so a
	// refusal leaves nothing behind and no other account can swap an entry
	// in a parent between the check and the write. The binary directory is
	// checked again once it exists.
	steps := make([]Step, 0, len(darwinSafeParents)+24)
	for _, p := range darwinSafeParents {
		steps = append(steps, Step{SafeDir: p})
	}
	if newAccount {
		steps = append(steps,
			run("/usr/bin/dscl", ".", "-create", g),
			run("/usr/bin/dscl", ".", "-create", g, "PrimaryGroupID", n),
			run("/usr/bin/dscl", ".", "-create", g, "RealName", "cilockd"),
			run("/usr/bin/dscl", ".", "-create", u),
			run("/usr/bin/dscl", ".", "-create", u, "UniqueID", n),
			run("/usr/bin/dscl", ".", "-create", u, "RealName", "cilockd"),
		)
	}
	// The id lists DarwinRoleID reads show a reused account's uid and its
	// group's gid, nothing else. So these are set on every install, not only
	// a fresh one: dscl -create on an existing record sets the attribute, and
	// a reused _cilockd with another primary group, a login shell or a
	// password is brought back to the role account (#14784).
	steps = append(steps,
		run("/usr/bin/dscl", ".", "-create", g, "Password", "*"),
		run("/usr/bin/dscl", ".", "-create", u, "PrimaryGroupID", n),
		run("/usr/bin/dscl", ".", "-create", u, "UserShell", "/usr/bin/false"),
		run("/usr/bin/dscl", ".", "-create", u, "NFSHomeDirectory", "/var/empty"),
		run("/usr/bin/dscl", ".", "-create", u, "Password", "*"),
		run("/usr/bin/dscl", ".", "-create", u, "IsHidden", "1"),
	)
	for i := range darwinDirs {
		d := darwinDirs[i]
		steps = append(steps, Step{Dir: &d})
	}
	steps = append(steps,
		// The log directory is root's by now, so nothing can be planted
		// beside the file between this step and launchd opening it.
		Step{File: &Node{Path: DarwinLogFile, Owner: DarwinServiceUser + ":admin", Mode: 0o640}},
		Step{SafeDir: DarwinBinaryDir},
		run("/usr/bin/install", "-o", "root", "-g", "wheel", "-m", "0755", source, DarwinBinaryPath))
	rec, err := json.MarshalIndent(installRecord{
		Listen: ListenAddr, User: DarwinServiceUser, UID: id, GID: id, Label: LaunchdLabel,
		Binary: DarwinBinaryPath, Codesign: "skipped(unsigned-release)",
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	steps = append(steps,
		Step{Write: &Write{Path: DarwinInstallRecord, Mode: 0o644, Content: append(rec, '\n')}},
		Step{Write: &Write{Path: LaunchdPlistPath, Mode: 0o644, Content: []byte(LaunchdPlist)}},
		run("/bin/launchctl", "bootstrap", "system", LaunchdPlistPath),
	)
	return steps, nil
}

// DarwinUninstallPlan removes what install created. Without purge it keeps
// the state, the logs, install.json and the account, so a reinstall keeps the
// same uid. loaded says whether launchd has the job, read before planning.
//
// rm follows a symlink in any component above its operand, never the operand
// itself. So every parent of a removed path is checked root-only before
// anything is removed, and the binary goes with its directory rather than by
// a path through it: a DarwinBinaryDir swapped for a link is removed as a
// link, and nothing outside the install is (#13856 round 3).
func DarwinUninstallPlan(loaded, purge bool) []Step {
	steps := make([]Step, 0, len(darwinSafeParents)+10)
	for _, p := range darwinSafeParents {
		steps = append(steps, Step{SafeDir: p})
	}
	if loaded {
		steps = append(steps, run("/bin/launchctl", "bootout", "system/"+LaunchdLabel))
	}
	steps = append(steps,
		run("/bin/rm", "-f", LaunchdPlistPath),
		run("/bin/rm", "-rf", DarwinBinaryDir),
	)
	if purge {
		steps = append(steps,
			run("/bin/rm", "-rf", DarwinStateDir),
			run("/bin/rm", "-rf", DarwinPublicDir),
			run("/bin/rm", "-rf", DarwinLogDir),
			run("/bin/rm", "-rf", "/Library/Preferences/"+LaunchdLabel),
			run("/usr/bin/dscl", ".", "-delete", "/Users/"+DarwinServiceUser),
			run("/usr/bin/dscl", ".", "-delete", "/Groups/"+DarwinServiceUser),
		)
	}
	return steps
}

// DarwinRoleID picks the role account's id from `dscl . -list /Users
// UniqueID` and `dscl . -list /Groups PrimaryGroupID` output. An existing
// _cilockd account is reused only when its uid and gid are equal, in range,
// its group exists with that gid, and no other user or group holds that id;
// anything else is a conflict an
// operator resolves. Otherwise the lowest id free as both a uid and a gid.
func DarwinRoleID(users, groups string) (id int, newAccount bool, err error) {
	uids, err := parseDSCLList(users)
	if err != nil {
		return 0, false, err
	}
	gids, err := parseDSCLList(groups)
	if err != nil {
		return 0, false, err
	}
	uid, haveUser := uids[DarwinServiceUser]
	gid, haveGroup := gids[DarwinServiceUser]
	switch {
	case haveUser && haveGroup && reusableRoleID(uids, gids, uid, gid):
		return uid, false, nil
	case haveUser || haveGroup:
		return 0, false, &RefusalError{newRefusal(CodeInstallAccountConflict, "install", ActorOperator,
			"an account or group named _cilockd exists but is not the role account install creates; remove it or fix its ids, then rerun cilock daemon install",
			map[string]string{"uid": strconv.Itoa(uid), "gid": strconv.Itoa(gid)})}
	}
	taken := map[int]bool{}
	for _, v := range uids {
		taken[v] = true
	}
	for _, v := range gids {
		taken[v] = true
	}
	for n := darwinRoleIDMin; n <= darwinRoleIDMax; n++ {
		if !taken[n] {
			return n, true, nil
		}
	}
	return 0, false, fmt.Errorf("cilockd: no id in %d-%d is free as both a uid and a gid", darwinRoleIDMin, darwinRoleIDMax)
}

// reusableRoleID says whether an existing _cilockd user (uid) and group (gid)
// are the role account install creates: equal ids, in range, held by no
// other user or group.
func reusableRoleID(uids, gids map[string]int, uid, gid int) bool {
	return uid == gid && uid >= darwinRoleIDMin && uid <= darwinRoleIDMax &&
		!idShared(uids, uid) && !idShared(gids, gid)
}

// idShared says whether an account other than _cilockd holds id. Ownership
// is by number, so that account would own the daemon's state too.
func idShared(ids map[string]int, id int) bool {
	for name, v := range ids {
		if v == id && name != DarwinServiceUser {
			return true
		}
	}
	return false
}

// parseDSCLList reads `dscl . -list <path> <key>` output: a name, spaces,
// one integer per line. A line it cannot read fails the parse; a duplicate
// name does too, because either could hide the account it is looking for.
func parseDSCLList(s string) (map[string]int, error) {
	out := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("dscl: unexpected line %q", line)
		}
		v, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, fmt.Errorf("dscl: unexpected id in %q", line)
		}
		if _, dup := out[f[0]]; dup {
			return nil, fmt.Errorf("dscl: %s listed twice", f[0])
		}
		out[f[0]] = v
	}
	return out, nil
}
