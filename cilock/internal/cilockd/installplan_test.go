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
// only, named explicitly (an empty list keeps the account's defaults, U-W2);
// the peer resolver as SYSTEM with SeDebugPrivilege only; the
// service environment carries the listen address and the gate, nothing else.
func TestWindowsInstallPlanServices(t *testing.T) {
	got := map[string]*ServicePlan{}
	for _, s := range WindowsInstallPlan() {
		if s.Service != nil {
			got[s.Service.Name] = s.Service
		}
	}
	d, p := got[DaemonServiceName], got[PeerServiceName]
	if d == nil || p == nil || len(got) != 2 {
		t.Fatalf("services %v, want exactly %s and %s", got, DaemonServiceName, PeerServiceName)
	}
	if d.Account != `NT SERVICE\cilockd` || !slices.Equal(d.RequiredPrivileges, []string{"SeChangeNotifyPrivilege"}) {
		t.Errorf("daemon runs as %q with privileges %v; want NT SERVICE\\cilockd with SeChangeNotifyPrivilege only", d.Account, d.RequiredPrivileges)
	}
	if !slices.Equal(d.DependsOn, []string{PeerServiceName}) {
		t.Errorf("daemon depends on %v", d.DependsOn)
	}
	if p.Account != "LocalSystem" || !slices.Equal(p.RequiredPrivileges, []string{"SeDebugPrivilege"}) {
		t.Errorf("peer resolver runs as %q with %v", p.Account, p.RequiredPrivileges)
	}
	allowed := map[string]string{"CILOCKD_LISTEN": ListenAddr, "CILOCK_EXPERIMENTAL_DAEMON": "1"}
	for _, v := range []*ServicePlan{d, p} {
		for _, kv := range v.Environment {
			k, val, _ := strings.Cut(kv, "=")
			if want, ok := allowed[k]; !ok || val != want {
				t.Errorf("%s environment carries %q", v.Name, kv)
			}
		}
		if len(v.FailureActions) != 3 || v.FailureActions[2] != "none" || v.FailureResetSecs <= 0 {
			t.Errorf("%s failure actions %v/%ds: a third crash in the window must stay down", v.Name, v.FailureActions, v.FailureResetSecs)
		}
	}
}
