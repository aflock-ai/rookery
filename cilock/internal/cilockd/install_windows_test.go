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
	"io"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The SID the installer derives for a service that does not exist yet is the
// one Windows resolves for a service that does: EventLog is on every host.
func TestServiceSIDForMatchesWindows(t *testing.T) {
	got, err := ServiceSIDFor("EventLog")
	if err != nil {
		t.Fatal(err)
	}
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\EventLog`)
	if err != nil {
		t.Skipf("this host does not resolve NT SERVICE\\EventLog: %v", err)
	}
	if got != sid.String() {
		t.Fatalf("derived %s, Windows resolves %s", got, sid)
	}
	if !serviceSID.MatchString(got) {
		t.Errorf("%s does not match the service SID form OwnerPipeSDDL requires", got)
	}
}

func TestInstallerSubstitutionRefusesAMissingPlaceholder(t *testing.T) {
	in := &Installer{service: "S-1-5-80-1-2-3-4-5", Owner: testOwnerSID}
	got, err := in.subst("O:" + DaemonSIDPlaceholder + `{"o":"` + OwnerSIDPlaceholder + `"}`)
	if want := "O:S-1-5-80-1-2-3-4-5" + `{"o":"` + testOwnerSID + `"}`; err != nil || got != want {
		t.Fatalf("subst: %q, %v; want %q", got, err, want)
	}
	in.Owner = OwnerSIDPlaceholder
	if _, err := in.subst(OwnerSIDPlaceholder); err == nil {
		t.Error("a surviving placeholder was accepted")
	}
}

func TestInstallerRefusesAnUnelevatedRun(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("this process is elevated")
	}
	in := &Installer{Owner: testOwnerSID, Log: io.Discard}
	if err := in.Run([]PlanStep{{Op: OpRequireElevated}}); err == nil {
		t.Fatal("require-elevated passed for an unelevated token")
	}
}

func TestInstallerRefusesAGroupAsOwner(t *testing.T) {
	in := &Installer{Owner: "S-1-5-32-545", Log: io.Discard}
	err := in.Run([]PlanStep{{Op: OpWriteRecord, Root: RootProgramData, Path: `cilockd\install.json`, SDDL: "D:P", Content: "{}"}})
	if err == nil || !strings.Contains(err.Error(), "owner SID") {
		t.Fatalf("a group SID was accepted as the owner: %v", err)
	}
}

// The daemon reads who it serves from the record only when the record is the
// descriptor the plan wrote.
func TestReadInstallOwnerChecksTheRecordDescriptor(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("setting SYSTEM or Administrators as owner needs an elevated token")
	}
	if err := enableTokenPrivilege("SeRestorePrivilege"); err != nil {
		t.Skip(err)
	}
	rb, err := BuildInstallRecord(testOwnerSID, []RecordEntry{{Root: RootProgramData, Path: `cilockd\install.json`, Kind: KindFile}})
	if err != nil {
		t.Fatal(err)
	}
	body := rb + "\n"
	write := func(name, sddl string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := createFile(p, sddl, func(w io.Writer) error { _, err := io.WriteString(w, body); return err }); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.json", "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)")
	if got, err := readInstallOwnerAt(good); err != nil || got != testOwnerSID {
		t.Fatalf("the plan's own record was refused: %q, %v", got, err)
	}
	for name, sddl := range map[string]string{
		"users can write":       "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFW;;;BU)",
		"authenticated writes":  "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;AU)",
		"everyone full":         "O:BAG:BAD:P(A;;FA;;;WD)",
		"owned by a plain user": "O:" + testOwnerSID + "G:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)",
	} {
		if _, err := readInstallOwnerAt(write(strings.ReplaceAll(name, " ", "-")+".json", sddl)); err == nil {
			t.Errorf("%s: the record was accepted", name)
		}
	}
}
