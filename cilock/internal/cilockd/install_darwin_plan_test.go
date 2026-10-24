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

// jade:ring local

package cilockd

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"
)

const (
	dsclUsers  = "_amavisd 83\nroot 0\nrunner 501\n_taken 450\n"
	dsclGroups = "admin 80\nwheel 0\n_taken 450\n_also 451\n"
)

func wantRefusal(t *testing.T, err error, code string) {
	t.Helper()
	var re *RefusalError
	if !errors.As(err, &re) || re.Refusal.Code != code {
		t.Fatalf("got %v, want refusal %s", err, code)
	}
}

func planLines(steps []Step) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.String())
	}
	return out
}

func TestDarwinInstallPlanCreatesTheRoleAccountAndLayout(t *testing.T) {
	id, fresh, err := DarwinRoleID(dsclUsers, dsclGroups)
	// 450 is taken as a uid and a gid, 451 as a gid: the first id free as both is 452.
	if err != nil || id != 452 || !fresh {
		t.Fatalf("role id %d fresh %v: %v", id, fresh, err)
	}
	steps, err := DarwinInstallPlan(id, fresh, "/tmp/cilock")
	if err != nil {
		t.Fatal(err)
	}
	lines := planLines(steps)
	all := strings.Join(lines, "\n")
	for _, want := range []string{
		"/usr/bin/dscl . -create /Users/_cilockd UniqueID 452",
		"/usr/bin/dscl . -create /Users/_cilockd PrimaryGroupID 452",
		"/usr/bin/dscl . -create /Groups/_cilockd PrimaryGroupID 452",
		"/usr/bin/dscl . -create /Users/_cilockd UserShell /usr/bin/false",
		"directory /var/db/cilockd mode 0711 owner _cilockd:_cilockd (never through a link)",
		"directory /var/log/cilockd mode 0750 owner root:admin (never through a link)",
		"file " + DarwinLogFile + " mode 0640 owner _cilockd:admin (never through a link or a second name)",
		"directory /usr/local/libexec/cilockd mode 0755 owner root:wheel (never through a link)",
		"check /usr/local/libexec/cilockd and every ancestor",
		"check /Library/LaunchDaemons and every ancestor",
		"/usr/bin/install -o root -g wheel -m 0755 /tmp/cilock /usr/local/libexec/cilockd/cilock",
		"write " + LaunchdPlistPath + " mode 0644 owner root sha256 ",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("plan lacks %q", want)
		}
	}
	// The ancestor check precedes the copy, and bootstrap is last, so
	// launchd never starts a daemon whose files are not all in place.
	if strings.Index(all, "check /usr/local/libexec/cilockd") > strings.Index(all, "/usr/bin/install") {
		t.Error("the binary is copied before its directory is checked")
	}
	// A refusal from an ancestor check must leave nothing behind, so the
	// checks above the binary, the plist and install.json come before any
	// account, directory or file is created.
	for i, want := range []string{"/usr/local/libexec", "/Library/LaunchDaemons", "/Library/Preferences", "/private/var/db", "/private/var/log"} {
		if !strings.HasPrefix(lines[i], "check "+want+" and every ancestor:") {
			t.Fatalf("step %d is %q, want the check of %s before anything changes", i, lines[i], want)
		}
	}
	if lines[len(lines)-1] != "/bin/launchctl bootstrap system "+LaunchdPlistPath {
		t.Errorf("last step is %q, want the bootstrap", lines[len(lines)-1])
	}
	var plist, record []byte
	for _, s := range steps {
		if s.Write != nil && s.Write.Path == LaunchdPlistPath {
			plist = s.Write.Content
		}
		if s.Write != nil && s.Write.Path == DarwinInstallRecord {
			record = s.Write.Content
		}
	}
	if string(plist) != LaunchdPlist {
		t.Error("the plist written is not the rendered one")
	}
	var rec installRecord
	if err := json.Unmarshal(record, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.UID != 452 || rec.GID != 452 || rec.User != "_cilockd" || rec.Listen != ListenAddr || rec.Codesign != "skipped(unsigned-release)" {
		t.Fatalf("install.json %+v", rec)
	}
}

// A reinstall over a matching account creates no record and rewrites no id
// DarwinRoleID verified, but re-asserts every attribute that id lists cannot
// show: a reused _cilockd with another primary group, a login shell or a
// password would otherwise be kept as found (#14784).
func TestDarwinInstallPlanReassertsAReusedAccount(t *testing.T) {
	steps, err := DarwinInstallPlan(452, false, "/tmp/cilock")
	if err != nil {
		t.Fatal(err)
	}
	lines := planLines(steps)
	var dscl []string
	for _, l := range lines {
		if strings.HasPrefix(l, "/usr/bin/dscl ") {
			dscl = append(dscl, l)
		}
	}
	for _, refused := range []string{
		"/usr/bin/dscl . -create /Users/_cilockd",
		"/usr/bin/dscl . -create /Groups/_cilockd",
	} {
		if slices.Contains(dscl, refused) {
			t.Errorf("a reinstall recreates a record: %q", refused)
		}
	}
	for _, l := range dscl {
		if strings.Contains(l, " UniqueID ") || strings.HasPrefix(l, "/usr/bin/dscl . -create /Groups/_cilockd PrimaryGroupID") {
			t.Errorf("a reinstall rewrites an id DarwinRoleID verified: %q", l)
		}
	}
	for _, want := range []string{
		"/usr/bin/dscl . -create /Users/_cilockd PrimaryGroupID 452",
		"/usr/bin/dscl . -create /Users/_cilockd UserShell /usr/bin/false",
		"/usr/bin/dscl . -create /Users/_cilockd NFSHomeDirectory /var/empty",
		"/usr/bin/dscl . -create /Users/_cilockd Password *",
		"/usr/bin/dscl . -create /Users/_cilockd IsHidden 1",
		"/usr/bin/dscl . -create /Groups/_cilockd Password *",
	} {
		if !slices.Contains(dscl, want) {
			t.Errorf("a reinstall keeps the found account without %q", want)
		}
	}
	// The re-assertion changes the account, so it waits for the ancestor
	// checks like every other change.
	for i := range darwinSafeParents {
		if !strings.HasPrefix(lines[i], "check ") {
			t.Fatalf("step %d is %q, want the ancestor checks first", i, lines[i])
		}
	}
}

func TestDarwinRoleIDReusesOnlyAMatchingAccount(t *testing.T) {
	id, fresh, err := DarwinRoleID("_cilockd 460\n", "_cilockd 460\n")
	if err != nil || id != 460 || fresh {
		t.Fatalf("matching account: %d %v %v", id, fresh, err)
	}
	for _, lists := range [][2]string{
		{"_cilockd 460\n", "_cilockd 461\n"}, // uid and gid differ
		{"_cilockd 501\n", "_cilockd 501\n"}, // out of range
		{"_cilockd 460\n", ""},               // user without a group
		{"", "_cilockd 460\n"},               // group without a user
		{"_cilockd 0\n", "_cilockd 0\n"},     // root
		// another account shares the uid or gid, and permissions are by
		// number, so it would own the daemon's state (#13856 round 3)
		{"_cilockd 460\nother 460\n", "_cilockd 460\n"},
		{"_cilockd 460\n", "_cilockd 460\nother 460\n"},
	} {
		_, _, err := DarwinRoleID(lists[0], lists[1])
		wantRefusal(t, err, CodeInstallAccountConflict)
	}
	var full strings.Builder
	for n := darwinRoleIDMin; n <= darwinRoleIDMax; n++ {
		fmt.Fprintf(&full, "u%d %d\n", n, n)
	}
	if _, _, err := DarwinRoleID(full.String(), ""); err == nil {
		t.Fatal("an id was chosen when 450-499 are all taken")
	}
	for _, bad := range []string{"root\n", "root zero\n", "root 0\nroot 1\n", "a b c\n"} {
		if _, _, err := DarwinRoleID(bad, ""); err == nil {
			t.Errorf("dscl output %q parsed", bad)
		}
	}
}

func TestDarwinInstallPlanRefusesABadSourceOrID(t *testing.T) {
	if _, err := DarwinInstallPlan(452, true, "cilock"); err == nil {
		t.Fatal("a relative source path was planned")
	}
	for _, id := range []int{0, 449, 500} {
		if _, err := DarwinInstallPlan(id, true, "/tmp/cilock"); err == nil {
			t.Fatalf("id %d outside 450-499 was planned", id)
		}
	}
}

// Uninstall without purge keeps state, logs, install.json and the account;
// with purge it removes exactly what install created, and nothing else.
func TestDarwinUninstallPlanRemovesWhatInstallCreated(t *testing.T) {
	keepPlan := DarwinUninstallPlan(true, false)
	keep := strings.Join(planLines(keepPlan), "\n")
	for _, s := range keepPlan {
		if len(s.Argv) > 0 {
			if s.String() != "/bin/launchctl bootout system/"+LaunchdLabel {
				t.Errorf("uninstall does not boot the job out before it removes anything:\n%s", keep)
			}
			break
		}
	}
	for _, kept := range []string{DarwinStateDir, DarwinLogDir, "dscl"} {
		if strings.Contains(keep, kept) {
			t.Errorf("uninstall without --purge touches %s", kept)
		}
	}
	purge := DarwinUninstallPlan(false, true)
	removed := map[string]bool{}
	for _, s := range purge {
		if strings.Contains(s.String(), "bootout") {
			t.Error("bootout of a job launchd does not have")
		}
		if len(s.Argv) > 0 {
			removed[s.Argv[len(s.Argv)-1]] = true
		}
	}
	for _, d := range darwinDirs {
		if !removed[d.Path] {
			t.Errorf("purge leaves %s", d.Path)
		}
	}
	for _, p := range []string{LaunchdPlistPath, DarwinBinaryDir, "/Users/_cilockd", "/Groups/_cilockd"} {
		if !removed[p] {
			t.Errorf("purge leaves %s", p)
		}
	}
	for p := range removed {
		if !strings.Contains(p, "cilockd") {
			t.Errorf("purge removes %s, which install never created", p)
		}
	}
}

// Root creates and owns every directory and the log file install manages. A
// managed entry inside a directory _cilockd owns could be swapped for a
// symlink between installs, and a pre-existing log file could be a planted
// symlink or hard link (#13856, both review rounds). So no managed entry's
// parent is one _cilockd owns, every parent is checked root-only before
// anything changes, and every directory and file is a Dir or File step,
// which never follows a link (ApplyNode, install_node_unix_test.go proves
// it on a real filesystem). No argv step may mkdir, chown, chmod or touch.
func TestDarwinInstallPlanNeverFollowsADaemonPlantedSymlink(t *testing.T) {
	daemonOwned := map[string]bool{}
	for _, d := range darwinDirs {
		if strings.HasPrefix(d.Owner, DarwinServiceUser+":") {
			daemonOwned[d.Path] = true
		}
	}
	steps, err := DarwinInstallPlan(452, true, "/tmp/cilock")
	if err != nil {
		t.Fatal(err)
	}
	checked := map[string]bool{}
	for _, s := range steps {
		if s.SafeDir != "" {
			checked[s.SafeDir] = true
		}
	}
	// launchd opens the log file for the job; it must not sit where
	// _cilockd could replace it with a symlink either.
	if daemonOwned[path.Dir(DarwinLogFile)] {
		t.Errorf("%s sits in a directory _cilockd owns", DarwinLogFile)
	}
	for _, d := range darwinDirs {
		parent := path.Dir(d.Path)
		if daemonOwned[parent] {
			t.Errorf("%s sits in %s, which _cilockd owns and could swap for a symlink", d.Path, parent)
		}
		if !checked[strings.Replace(parent, "/var/", "/private/var/", 1)] {
			t.Errorf("the parent of %s (%s) is never checked root-only", d.Path, parent)
		}
	}
	nodes := map[string]bool{}
	for _, s := range steps {
		switch {
		case s.Dir != nil:
			nodes[s.Dir.Path] = true
		case s.File != nil:
			nodes[s.File.Path] = true
		case len(s.Argv) > 0:
			switch path.Base(s.Argv[0]) {
			case "mkdir", "chown", "chmod", "touch", "ln", "cp", "mv":
				t.Errorf("%q acts on a path by name as root; use a Dir or File step", s.String())
			}
		}
	}
	for _, d := range darwinDirs {
		if !nodes[d.Path] {
			t.Errorf("%s is not created by a Dir step", d.Path)
		}
	}
	if !nodes[DarwinLogFile] {
		t.Errorf("%s is not created by a File step", DarwinLogFile)
	}
}

// The plan's paths are macOS paths on every host: the Windows legs run this
// file too, and filepath would turn /usr/local/libexec into \usr\local\libexec
// (#13856, round 2).
func TestDarwinSafeParentsAreSlashPathsOnEveryHost(t *testing.T) {
	for _, p := range darwinSafeParents {
		if !strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
			t.Errorf("safe parent %q is not a macOS path", p)
		}
	}
}

// Uninstall runs rm as root by path. If any component above the removed
// entry were a symlink, rm would follow it: a DarwinBinaryDir swapped for a
// link to /usr/bin turns "rm -f .../cilockd/cilock" into removing
// /usr/bin/cilock (#13856 round 3). So every removed path's parent is checked
// root-only before anything is removed, and nothing is removed through a
// directory the plan does not check: the binary goes with its directory, and
// rm never follows its final operand.
func TestDarwinUninstallPlanRemovesOnlyUnderCheckedParents(t *testing.T) {
	for _, tc := range []struct{ loaded, purge bool }{{true, false}, {false, false}, {true, true}, {false, true}} {
		checked := map[string]bool{}
		removing := false
		for _, s := range DarwinUninstallPlan(tc.loaded, tc.purge) {
			if s.SafeDir != "" {
				if removing {
					t.Errorf("%+v: %s is checked after a removal", tc, s.SafeDir)
				}
				checked[s.SafeDir] = true
				continue
			}
			if len(s.Argv) == 0 || path.Base(s.Argv[0]) != "rm" {
				continue
			}
			removing = true
			target := s.Argv[len(s.Argv)-1]
			parent := strings.Replace(path.Dir(target), "/var/", "/private/var/", 1)
			if !checked[parent] {
				t.Errorf("%+v: %q removes through %s, which is never checked root-only", tc, s.String(), parent)
			}
		}
		if !removing {
			t.Errorf("%+v: the plan removes nothing", tc)
		}
	}
}
