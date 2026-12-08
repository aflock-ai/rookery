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
	"slices"
	"strings"
	"testing"
)

func TestParseInstallRecord(t *testing.T) {
	const created = `"created":[{"root":"ProgramData","path":"cilockd\\install.json","kind":"file"}]`
	got, err := ParseInstallRecord([]byte(`{"version":2,"owner_sid":"` + testOwnerSID + `",` + created + `}` + "\n"))
	if err != nil || got != testOwnerSID {
		t.Fatalf("got %q, %v", got, err)
	}
	for name, body := range map[string]string{
		"empty":           ``,
		"not json":        `owner`,
		"wrong version":   `{"version":3,"owner_sid":"` + testOwnerSID + `",` + created + `}`,
		"missing version": `{"owner_sid":"` + testOwnerSID + `",` + created + `}`,
		"no owner":        `{"version":2,` + created + `}`,
		"everyone":        `{"version":2,"owner_sid":"S-1-1-0",` + created + `}`,
		"unknown field":   `{"version":2,"owner_sid":"` + testOwnerSID + `","also":"S-1-1-0",` + created + `}`,
		"trailing":        `{"version":2,"owner_sid":"` + testOwnerSID + `",` + created + `}{"version":2,"owner_sid":"` + testOtherSID + `",` + created + `}`,
	} {
		if sid, err := ParseInstallRecord([]byte(body)); err == nil {
			t.Errorf("%s: accepted, owner %q", name, sid)
		}
	}
}

func TestCheckRecordDescriptor(t *testing.T) {
	plan := []pipeACE{{0, 0, 0x1f01ff, sidSystem}, {0, 0, 0x1f01ff, sidAdministrators}, {0, 0, 0x1200a9, "S-1-5-32-545"}}
	if err := CheckRecordDescriptor(sidAdministrators, plan); err != nil {
		t.Fatalf("the plan's own descriptor was refused: %v", err)
	}
	if err := CheckRecordDescriptor(sidSystem, plan); err != nil {
		t.Fatalf("SYSTEM owner refused: %v", err)
	}
	if err := CheckRecordDescriptor(testOwnerSID, plan); err == nil {
		t.Error("a user-owned record was accepted")
	}
	for _, mask := range []uint32{0x2, 0x4, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000, 0x1f01ff} {
		bad := append(append([]pipeACE{}, plan...), pipeACE{0, 0, mask, testOwnerSID})
		if err := CheckRecordDescriptor(sidAdministrators, bad); err == nil {
			t.Errorf("a user ACE with mask %#x was accepted", mask)
		}
	}
	// A deny ACE never grants, and a read-only ACE for a user is the plan's own.
	ok := append(append([]pipeACE{}, plan...), pipeACE{1, 0, 0x1f01ff, testOwnerSID}, pipeACE{0, 0, 0x120089, testOwnerSID})
	if err := CheckRecordDescriptor(sidAdministrators, ok); err != nil {
		t.Errorf("deny and read ACEs refused: %v", err)
	}
}

// ---- install record v2: what the install created, and nothing else ----

func rec(root InstallRoot, path, kind string) RecordEntry {
	return RecordEntry{Root: root, Path: path, Kind: kind}
}

func goodCreated() []RecordEntry {
	return []RecordEntry{
		rec(RootProgramData, `cilockd`, KindDir),
		rec(RootProgramData, `cilockd\install-logs`, KindDir),
		rec(RootProgramData, `cilockd\install-logs\`+strings.Repeat("a", 32)+`.log`, KindFile),
		rec(RootProgramFiles, `cilockd`, KindDir),
		rec(RootProgramData, `cilockd\keys`, KindTree),
		rec(RootProgramData, `cilockd\install.json`, KindFile),
	}
}

func TestInstallRecordRoundTripsWhatTheInstallerWrites(t *testing.T) {
	body, err := BuildInstallRecord(testOwnerSID, goodCreated())
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseInstallRecordFull([]byte(body))
	if err != nil {
		t.Fatalf("the installer's own record was refused: %v\n%s", err, body)
	}
	if got.OwnerSID != testOwnerSID || len(got.Created) != 6 {
		t.Fatalf("round trip: %+v", got)
	}
	if owner, err := ParseInstallRecord([]byte(body)); err != nil || owner != testOwnerSID {
		t.Fatalf("owner read: %q, %v", owner, err)
	}
}

// A record is data an attacker may try to forge or edit. Every entry must be
// one of the paths the install plan itself creates, with the kind the plan
// creates it as, so no record can aim the uninstall anywhere else.
func TestInstallRecordRefusesEntriesTheInstallNeverCreates(t *testing.T) {
	bad := map[string]RecordEntry{
		"parent escape":            rec(RootProgramData, `cilockd\..\..\Users`, KindTree),
		"escape under a known dir": rec(RootProgramData, `cilockd\keys\..`, KindTree),
		"absolute":                 rec(RootProgramData, `C:\Users`, KindTree),
		"other root":               rec(RootProgramData, `Windows`, KindTree),
		"other name":               rec(RootProgramData, `cilockd\Users`, KindTree),
		"a deeper path":            rec(RootProgramData, `cilockd\keys\k1`, KindTree),
		"slash form":               rec(RootProgramData, `cilockd/keys`, KindTree),
		"short name":               rec(RootProgramData, `CILOCK~1`, KindDir),
		"trailing dot":             rec(RootProgramData, `cilockd.`, KindDir),
		"stream":                   rec(RootProgramData, `cilockd\keys:x`, KindTree),
		"unknown root":             rec("System32", `cilockd`, KindTree),
		"empty":                    rec(RootProgramData, ``, KindTree),
		"empty root":               rec("", `cilockd`, KindTree),
		"tree where a file goes":   rec(RootProgramData, `cilockd\install.json`, KindTree),
		"file where a tree goes":   rec(RootProgramData, `cilockd\keys`, KindFile),
		"recursive state root":     rec(RootProgramData, `cilockd`, KindTree),
		"unknown kind":             rec(RootProgramData, `cilockd\keys`, "everything"),
		"program files other":      rec(RootProgramFiles, `cilockd\keys`, KindTree),
		"program files other dir":  rec(RootProgramFiles, `Common Files`, KindTree),
		"program files as a tree":  rec(RootProgramFiles, `cilockd`, KindTree),
		"logs dir as a tree":       rec(RootProgramData, `cilockd\install-logs`, KindTree),
		"a log with another name":  rec(RootProgramData, `cilockd\install-logs\deployment.log`, KindFile),
		"a log traversing":         rec(RootProgramData, `cilockd\install-logs\..\keys\x.log`, KindFile),
	}
	for name, e := range bad {
		if _, err := BuildInstallRecord(testOwnerSID, []RecordEntry{e}); err == nil {
			t.Errorf("%s: builder accepted %+v", name, e)
		}
		raw, _ := json.Marshal(map[string]any{"version": 2, "owner_sid": testOwnerSID, "created": []RecordEntry{e}})
		if _, err := ParseInstallRecordFull(raw); err == nil {
			t.Errorf("%s: parser accepted a forged record naming %+v", name, e)
		}
	}
	dup := append(goodCreated(), rec(RootProgramData, `cilockd\keys`, KindTree))
	raw, _ := json.Marshal(map[string]any{"version": 2, "owner_sid": testOwnerSID, "created": dup})
	if _, err := ParseInstallRecordFull(raw); err == nil {
		t.Error("a record naming one tree twice was accepted")
	}
	for name, body := range map[string]string{
		"version one":      `{"version":1,"owner_sid":"` + testOwnerSID + `"}`,
		"no created":       `{"version":2,"owner_sid":"` + testOwnerSID + `"}`,
		"created is null":  `{"version":2,"owner_sid":"` + testOwnerSID + `","created":null}`,
		"unknown in entry": `{"version":2,"owner_sid":"` + testOwnerSID + `","created":[{"root":"ProgramData","path":"cilockd\\keys","kind":"tree","follow":true}]}`,
	} {
		if _, err := ParseInstallRecordFull([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Uninstall removes contents first, the record only after every other entry is
// gone (so a retry still has its proof), and the state root last.
func TestRemovalOrder(t *testing.T) {
	got := RemovalOrder(goodCreated())
	paths := make([]string, 0, len(got))
	for _, e := range got {
		paths = append(paths, string(e.Root)+`\`+e.Path)
	}
	want := []string{
		`ProgramData\cilockd\keys`, `ProgramData\cilockd\install-logs\` + strings.Repeat("a", 32) + `.log`,
		`ProgramData\cilockd\install-logs`, `ProgramData\cilockd\install.json`, `ProgramFiles\cilockd`, `ProgramData\cilockd`,
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("order\n got %v\nwant %v", paths, want)
	}
}

func TestCheckStateDirDescriptor(t *testing.T) {
	const svc = "S-1-5-80-1-2-3-4-5"
	plan := []pipeACE{{0, 0, 0x1f01ff, sidSystem}, {0, 0, 0x1f01ff, sidAdministrators}, {0, 0, 0x1f01ff, svc}}
	if err := CheckStateDirDescriptor(sidSystem, plan, svc); err != nil {
		t.Fatalf("the plan's own state root was refused: %v", err)
	}
	if err := CheckStateDirDescriptor(sidAdministrators, plan, svc); err != nil {
		t.Fatalf("Administrators-owned refused: %v", err)
	}
	for name, owner := range map[string]string{"a user": testOwnerSID, "the service": svc, "users group": "S-1-5-32-545"} {
		if err := CheckStateDirDescriptor(owner, plan, svc); err == nil {
			t.Errorf("a state root owned by %s was accepted", name)
		}
	}
	for _, mask := range []uint32{0x2, 0x4, 0x40, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000} {
		bad := append(append([]pipeACE{}, plan...), pipeACE{0, 0, mask, testOwnerSID})
		if err := CheckStateDirDescriptor(sidSystem, bad, svc); err == nil {
			t.Errorf("a user ACE with mask %#x was accepted on the state root", mask)
		}
	}
}

func TestValidateLogID(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 2)
	if err := ValidateLogID(good); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{
		"empty": "", "short": good[:31], "long": good + "0", "upper": strings.ToUpper(good),
		"dots": `..\..\Windows\System32\config\SAM`, "slash": good[:31] + `\`, "colon": good[:31] + ":", "space": good[:31] + " ",
	} {
		if err := ValidateLogID(id); err == nil {
			t.Errorf("%s: %q accepted", name, id)
		}
	}
	if InstallLogRel(good) != `cilockd\install-logs\`+good+`.log` {
		t.Errorf("log path %q", InstallLogRel(good))
	}
}

// A conditional allow ACE is read as an allow: its condition is not evaluated,
// so a write grant to a user behind one still fails the descriptor.
func TestDescriptorChecksReadAConditionalAllowAsAnAllow(t *testing.T) {
	const svc = "S-1-5-80-1-2-3-4-5"
	base := []pipeACE{{0, 0, 0x1f01ff, sidSystem}, {0, 0, 0x1f01ff, sidAdministrators}}
	cond := append(append([]pipeACE{}, base...), pipeACE{9, 0, 0x2, testOwnerSID})
	if err := CheckRecordDescriptor(sidAdministrators, cond); err == nil {
		t.Error("a conditional write grant to a user passed the record check")
	}
	if err := CheckStateDirDescriptor(sidSystem, cond, svc); err == nil {
		t.Error("a conditional write grant to a user passed the state directory check")
	}
}
