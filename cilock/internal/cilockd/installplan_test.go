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
	_ "embed"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// windowsPlanGolden is embedded, not read from disk, because the
// cilockd-matrix macOS and Windows legs run a compiled test binary with no
// source tree.
//
//go:embed testdata/windows/plan.txt
var windowsPlanGolden string

// The plan is pinned byte for byte in testdata/windows/plan.txt, so any
// change to what install would do is a reviewed diff. The text carries every
// field of every step. Regenerate with
// CILOCKD_UPDATE_GOLDEN=1 go test -run TestWindowsInstallPlanGolden.
func TestWindowsInstallPlanGolden(t *testing.T) {
	text, err := Render("windows")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", "windows", "plan.txt")
	if os.Getenv("CILOCKD_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Skipf("rewrote %s; rerun without CILOCKD_UPDATE_GOLDEN to compare", path)
	}
	if text != windowsPlanGolden {
		t.Errorf("plan drifted from %s:\n%s", path, text)
	}
	if again, _ := Render("windows"); again != text {
		t.Error("Render(windows) is not deterministic")
	}
}

// §5.5's order, by operation kind. A step moved ahead of the elevation and
// environment checks would run before the install has been allowed at all.
func TestWindowsInstallPlanOrder(t *testing.T) {
	var ops []string
	for _, s := range WindowsInstallPlan() {
		if len(ops) == 0 || ops[len(ops)-1] != s.Op {
			ops = append(ops, s.Op)
		}
	}
	want := []string{OpRequireElevated, OpRefuseEnv, OpMkdir, OpPlaceBinary, OpMkdir, OpWriteRecord, OpCreateService, OpStartService}
	if !slices.Equal(ops, want) {
		t.Fatalf("plan order %v, want %v", ops, want)
	}
}

var aceRE = regexp.MustCompile(`\(A;([A-Z]*);([A-Z0-9x]+);;;([^)]+)\)`)

// §5.3 as properties, so a golden regenerated carelessly still fails: every
// descriptor is protected and has an owner, nobody but the three privileged
// principals and the daemon holds more than read, Everyone and Anonymous
// appear nowhere, and every path stays under cilockd.
func TestWindowsInstallPlanDescriptors(t *testing.T) {
	privileged := map[string]bool{"SY": true, "BA": true, DaemonSIDPlaceholder: true}
	for _, s := range WindowsInstallPlan() {
		if s.Root != "" && (!strings.HasPrefix(s.Path, `cilockd`) || strings.Contains(s.Path, "..") || strings.ContainsAny(s.Path, "/:")) {
			t.Errorf("%s path %q escapes the cilockd tree", s.Op, s.Path)
		}
		if s.SDDL == "" {
			if s.Op == OpMkdir || s.Op == OpWriteRecord {
				t.Errorf("%s %s has no descriptor", s.Op, s.Path)
			}
			continue
		}
		if !strings.HasPrefix(s.SDDL, "O:") || !strings.Contains(s.SDDL, "D:P(") {
			t.Errorf("%s: descriptor %q lacks an owner or a protected DACL", s.Path, s.SDDL)
		}
		aces := aceRE.FindAllStringSubmatch(s.SDDL, -1)
		if len(aces) != strings.Count(s.SDDL, "(") {
			t.Errorf("%s: descriptor %q has an ACE this test does not understand", s.Path, s.SDDL)
		}
		for _, a := range aces {
			rights, who := a[2], a[3]
			if who == "WD" || who == "AN" || who == "AU" {
				t.Errorf("%s grants %s to %s", s.Path, rights, who)
			}
			if !privileged[who] && rights != "FR" && rights != "FRFX" {
				t.Errorf("%s grants %s to %s; only read is allowed there", s.Path, rights, who)
			}
		}
	}
}

// §5.1: the daemon runs as its virtual account with SeChangeNotifyPrivilege
// only, named explicitly (an empty list keeps the account's defaults, U-W2).
// There is no second service and no SYSTEM account in the plan, and the
// service environment carries the gate and no listen address: nothing binds
// 7717 by default (docs/design/planned/cilockd-windows-service.md).
func TestWindowsInstallPlanServices(t *testing.T) {
	var got []*ServicePlan
	for _, s := range WindowsInstallPlan() {
		if s.Service != nil {
			got = append(got, s.Service)
		}
	}
	if len(got) != 1 || got[0].Name != DaemonServiceName {
		t.Fatalf("services %v, want exactly %s", got, DaemonServiceName)
	}
	d := got[0]
	if d.Account != `NT SERVICE\cilockd` || !slices.Equal(d.RequiredPrivileges, []string{"SeChangeNotifyPrivilege"}) {
		t.Errorf("daemon runs as %q with privileges %v; want NT SERVICE\\cilockd with SeChangeNotifyPrivilege only", d.Account, d.RequiredPrivileges)
	}
	if len(d.DependsOn) != 0 {
		t.Errorf("daemon depends on %v", d.DependsOn)
	}
	if !slices.Equal(d.Environment, []string{"CILOCK_EXPERIMENTAL_DAEMON=1"}) {
		t.Errorf("service environment %v, want the gate only (no CILOCKD_LISTEN: TCP is off by default)", d.Environment)
	}
	if !slices.Equal(d.Args, []string{"daemon", "_serve"}) {
		t.Errorf("service args %v", d.Args)
	}
	if len(d.FailureActions) != 3 || d.FailureActions[2] != "none" || d.FailureResetSecs <= 0 {
		t.Errorf("failure actions %v/%ds: a third crash in the window must stay down", d.FailureActions, d.FailureResetSecs)
	}
}

// The record names the owner by placeholder only: the plan is a pure function
// of nothing the caller controls, and the installer substitutes its own token.
func TestWindowsInstallPlanRecordCarriesOwnerPlaceholder(t *testing.T) {
	n := 0
	for _, s := range WindowsInstallPlan() {
		if s.Op == OpWriteRecord {
			n++
			if !strings.Contains(s.Content, OwnerSIDPlaceholder) || strings.Contains(s.Content, "S-1-") {
				t.Errorf("record content %q", s.Content)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d install records", n)
	}
}

func TestWindowsUninstallPlan(t *testing.T) {
	plan := WindowsUninstallPlan()
	ops := make([]string, 0, len(plan))
	for _, s := range plan {
		ops = append(ops, s.Op)
		if s.Op == OpRemoveTree && (s.Path != installDir || (s.Root != RootProgramFiles && s.Root != RootProgramData)) {
			t.Errorf("remove-tree %s\\%s", s.Root, s.Path)
		}
	}
	want := []string{OpRequireElevated, OpStopService, OpDeleteService, OpRemoveTree, OpRemoveTree}
	if !slices.Equal(ops, want) {
		t.Fatalf("uninstall order %v, want %v", ops, want)
	}
}

// The service object's access list: nobody but SYSTEM and Administrators may
// start, stop, delete or reconfigure it, the owner may only look, and Everyone,
// Anonymous and Authenticated Users are not named.
func TestWindowsInstallPlanServiceDescriptor(t *testing.T) {
	var sddl string
	for _, s := range WindowsInstallPlan() {
		if s.Service != nil {
			sddl = s.Service.SDDL
		}
	}
	if !strings.Contains(sddl, ";;;"+OwnerSIDPlaceholder+")") {
		t.Fatalf("the service descriptor %q does not name the owner placeholder", sddl)
	}
	readOnly := map[string]bool{"CC": true, "LC": true, "SW": true, "LO": true, "CR": true, "RC": true}
	for _, a := range aceRE.FindAllStringSubmatch(sddl, -1) {
		rights, who := a[2], a[3]
		if who == "WD" || who == "AN" || who == "AU" || who == "BU" {
			t.Errorf("the service descriptor grants %s to %s", rights, who)
		}
		if who == "SY" || who == "BA" {
			continue
		}
		for i := 0; i+2 <= len(rights); i += 2 {
			if !readOnly[rights[i:i+2]] {
				t.Errorf("%s may %s on the service; only read rights are allowed to anyone but SYSTEM and Administrators", who, rights[i:i+2])
			}
		}
	}
}

// The uninstall preflight refuses a cilock.exe inside the tree it removes.
// The comparison must hold for every spelling Windows treats as the same path,
// and must not match a sibling that only shares the prefix.
func TestPathWithinTree(t *testing.T) {
	dir := `C:\Program Files\cilockd`
	for _, c := range []struct {
		path string
		want bool
	}{
		{`C:\Program Files\cilockd\cilock.exe`, true},
		{`c:\program files\CILOCKD\cilock.exe`, true},
		{`C:/Program Files/cilockd/cilock.exe`, true},
		{`C:\Program Files\cilockd`, true},
		{`C:\Program Files\cilockd\`, true},
		{`C:\Program Files\cilockd\sub\cilock.exe`, true},
		{`C:\Program Files\cilockd2\cilock.exe`, false},
		{`C:\Program Files\cilock.exe`, false},
		{`C:\Users\a\Downloads\cilock.exe`, false},
		{`D:\Program Files\cilockd\cilock.exe`, false},
	} {
		if got := PathWithinTree(c.path, dir); got != c.want {
			t.Errorf("PathWithinTree(%q, %q) = %v, want %v", c.path, dir, got, c.want)
		}
	}
	if PathWithinTree(`C:\x`, "") {
		t.Error("an empty tree must contain nothing")
	}
}

// The state root is made before anything under Program Files, so a state
// directory a user planted refuses the install before it has created a file.
func TestWindowsInstallPlanStartsWithTheStateRoot(t *testing.T) {
	var first *PlanStep
	for _, s := range WindowsInstallPlan() {
		if s.Op == OpMkdir || s.Op == OpPlaceBinary {
			first = &s
			break
		}
	}
	if first == nil || first.Root != RootProgramData || first.Path != installDir || first.SDDL != stateRootSDDL(DaemonSIDPlaceholder) {
		t.Fatalf("first creating step is %+v, want the ProgramData state root", first)
	}
}

// Everything the plan creates is something a record may name, in the kind the
// installer will record it as, so no install writes a record its own uninstall
// refuses.
func TestWindowsInstallPlanCreatesOnlyRecordablePaths(t *testing.T) {
	for _, s := range WindowsInstallPlan() {
		var e RecordEntry
		switch s.Op {
		case OpMkdir:
			e = RecordEntry{Root: s.Root, Path: s.Path, Kind: KindTree}
			if s.Path == installDir {
				e.Kind = KindDir
			}
		case OpPlaceBinary, OpWriteRecord:
			e = RecordEntry{Root: s.Root, Path: s.Path, Kind: KindFile}
		default:
			continue
		}
		if err := validateEntry(e); err != nil {
			t.Errorf("%s: %v", s.Op, err)
		}
	}
}

func TestWindowsInstallPlanRecordCarriesTheCreatedList(t *testing.T) {
	for _, s := range WindowsInstallPlan() {
		if s.Op == OpWriteRecord && !strings.Contains(s.Content, CreatedPlaceholder) {
			t.Errorf("record content %q has no %s", s.Content, CreatedPlaceholder)
		}
	}
}
