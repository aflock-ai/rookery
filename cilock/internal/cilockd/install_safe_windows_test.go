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
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// These tests are attacks from an unelevated user's capability, against the
// elevated install and uninstall. They need an elevated token (they plant
// objects owned by other accounts) and skip without one.

const adminFileSDDL = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)"

func needElevated(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("planting objects owned by other accounts needs an elevated token")
	}
	if err := errors.Join(enableTokenPrivilege("SeRestorePrivilege"), enableTokenPrivilege("SeTakeOwnershipPrivilege"), enableTokenPrivilege("SeBackupPrivilege")); err != nil {
		t.Skip(err)
	}
}

func tmpDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "w2-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func mustJunction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
}

// writeFileOwnedBy plants a file, in any directory, the service-only ones
// included. An elevated token gets into a directory whose DACL names only the
// service and SYSTEM through SeRestorePrivilege, and that privilege applies
// only to an open with backup intent: CreateDirectory passes it, a plain
// CreateFile does not and is refused there (#25429).
func writeFileOwnedBy(t *testing.T, p, owner, body string) {
	t.Helper()
	sddl := "O:" + owner + "G:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + owner + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h := createBackupIntent(t, p, windows.CREATE_NEW, &sa)
	f := os.NewFile(uintptr(h), p)
	if _, err := io.WriteString(f, body); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// createBackupIntent opens p for writing with backup semantics, never
// following a link, so SeRestorePrivilege admits it whatever the DACLs say.
func createBackupIntent(t *testing.T, p string, disposition uint32, sa *windows.SecurityAttributes) windows.Handle {
	t.Helper()
	pp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(pp, windows.GENERIC_WRITE, 0, sa, disposition,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatalf("creating %s with backup intent: %v", p, err)
	}
	return h
}

// plantSymlink makes link a symbolic link to target. CreateSymbolicLink opens
// without backup intent, so even elevated it is refused in a service-only
// directory; this creates the object with backup intent and sets the
// symlink's reparse data on that handle instead.
func plantSymlink(t *testing.T, link, target string, dir bool) {
	t.Helper()
	if err := enableTokenPrivilege("SeCreateSymbolicLinkPrivilege"); err != nil {
		t.Fatal(err)
	}
	disposition := uint32(windows.CREATE_NEW)
	if dir {
		if err := os.Mkdir(link, 0o700); err != nil {
			t.Fatal(err)
		}
		disposition = windows.OPEN_EXISTING
	}
	h := createBackupIntent(t, link, disposition, nil)
	defer func() { _ = windows.CloseHandle(h) }()
	buf := winio.EncodeReparsePoint(&winio.ReparsePoint{Target: target})
	var n uint32
	if err := windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buf[0], uint32(len(buf)), nil, 0, &n, nil); err != nil {
		t.Fatalf("making %s a symlink to %s: %v", link, target, err)
	}
}

func mkdirOwnedBy(t *testing.T, p, owner string) {
	t.Helper()
	sddl := "O:" + owner + "G:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + owner + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	pp, _ := windows.UTF16PtrFromString(p)
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(pp, &sa); err != nil {
		t.Fatal(err)
	}
}

func copySelf(t *testing.T, dest string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

func sha(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return string(s[:])
}

// ---- critical 1: the elevated child never opens a path the caller controls ----

func TestInstallLogIsMadeByTheElevatedChildUnderAnAdminDirectory(t *testing.T) {
	needElevated(t)
	base := tmpDir(t)
	id := strings.Repeat("ab", 16)
	lg, err := createInstallLogIn(base, id, testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(lg, "step 1\n")
	_ = lg.Close()
	if want := []RecordEntry{
		{Root: RootProgramData, Path: installDir, Kind: KindDir},
		{Root: RootProgramData, Path: installDir + `\` + installLogsDir, Kind: KindDir},
		{Root: RootProgramData, Path: InstallLogRel(id), Kind: KindFile},
	}; !slices.Equal(lg.Created, want) {
		t.Errorf("created %v, want %v", lg.Created, want)
	}
	if lg.Path != filepath.Join(base, "cilockd", "install-logs", id+".log") {
		t.Errorf("log at %s", lg.Path)
	}
	h, err := openNoFollow(lg.Path, windows.READ_CONTROL, shareAll)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	owner, aces, err := securityOfHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckRecordDescriptor(owner, aces); err != nil {
		t.Errorf("the log is writable by someone other than SYSTEM and Administrators: %v", err)
	}
	var caller *pipeACE
	for i := range aces {
		if aces[i].SID == testOwnerSID {
			caller = &aces[i]
		}
	}
	if caller == nil || caller.Mask != 0x120089 {
		t.Errorf("the caller's ACE is %+v; want exactly FILE_GENERIC_READ (0x120089)", caller)
	}
	for _, a := range aces {
		if a.SID == "S-1-5-32-545" || a.SID == "S-1-1-0" {
			t.Errorf("the log names %s", a.SID)
		}
	}
	in := &Installer{service: mustServiceSID(t)}
	rh, err := in.inspectStateRoot(filepath.Join(base, "cilockd"))
	if err != nil {
		t.Fatalf("the state root the log made is not one uninstall trusts: %v", err)
	}
	_ = windows.CloseHandle(rh)
}

func mustServiceSID(t *testing.T) string {
	t.Helper()
	s, err := ServiceSIDFor(DaemonServiceName)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The attacker plants a link where the log will go, pointing at a file only
// an administrator can write. The old child opened the path with O_TRUNC; the
// new one creates a new file or refuses.
func TestInstallLogNeverTruncatesWhatALinkNames(t *testing.T) {
	needElevated(t)
	base := tmpDir(t)
	first := strings.Repeat("00", 16)
	lg, err := createInstallLogIn(base, first, testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	_ = lg.Close()
	logs := filepath.Join(base, "cilockd", "install-logs")
	victim := filepath.Join(base, "victim.txt")
	if err := createFile(victim, adminFileSDDL, func(w io.Writer) error { _, err := io.WriteString(w, "SECRET"); return err }); err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, plant := range map[string]func(string) error{
		"symlink to a file":       func(at string) error { return os.Symlink(victim, at) },
		"dangling symlink":        func(at string) error { return os.Symlink(filepath.Join(base, "nope.txt"), at) },
		"hard link":               func(at string) error { return os.Link(victim, at) },
		"file the user pre-made":  func(at string) error { return os.WriteFile(at, []byte("mine"), 0o600) },
		"junction to a directory": func(at string) error { mustJunction(t, at, base); return nil },
	} {
		n++
		id := strings.Repeat("1", 31) + string("abcdef"[n])
		at := filepath.Join(logs, id+".log")
		if err := plant(at); err != nil {
			t.Fatalf("%s: planting: %v", name, err)
		}
		if lg, err := createInstallLogIn(base, id, testOwnerSID); err == nil {
			_ = lg.Close()
			t.Errorf("%s: the log was created over a planted name", name)
		}
		if b, _ := os.ReadFile(victim); string(b) != "SECRET" {
			t.Fatalf("%s: the administrator-only file now reads %q", name, b)
		}
	}
}

func TestInstallLogRefusesALinkedOrUserOwnedDirectory(t *testing.T) {
	needElevated(t)
	id := strings.Repeat("c", 32)
	t.Run("install-logs is a junction", func(t *testing.T) {
		base := tmpDir(t)
		elsewhere := filepath.Join(base, "elsewhere")
		_ = os.Mkdir(elsewhere, 0o700)
		// ensureDirStrict makes the state root with the install's descriptor. A
		// state root made first with os.Mkdir inherits the temp directory's
		// grant to this account, and ensureDirStrict rightly refuses it (#25429).
		if _, err := ensureDirStrict(filepath.Join(base, "cilockd"), stateRootSDDL(mustServiceSID(t)), mustServiceSID(t)); err != nil {
			t.Fatal(err)
		}
		mustJunction(t, filepath.Join(base, "cilockd", "install-logs"), elsewhere)
		if lg, err := createInstallLogIn(base, id, testOwnerSID); err == nil {
			_ = lg.Close()
			t.Fatal("a log was made through a junction")
		}
		if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
			t.Errorf("the junction target now holds %d entries", len(ents))
		}
	})
	t.Run("the state root is a junction", func(t *testing.T) {
		base := tmpDir(t)
		elsewhere := filepath.Join(base, "elsewhere")
		_ = os.Mkdir(elsewhere, 0o700)
		mustJunction(t, filepath.Join(base, "cilockd"), elsewhere)
		if lg, err := createInstallLogIn(base, id, testOwnerSID); err == nil {
			_ = lg.Close()
			t.Fatal("a log was made through a junction")
		}
		if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
			t.Errorf("the junction target now holds %d entries", len(ents))
		}
	})
	t.Run("the state root is owned by a user", func(t *testing.T) {
		base := tmpDir(t)
		mkdirOwnedBy(t, filepath.Join(base, "cilockd"), testOwnerSID)
		writeFileOwnedBy(t, filepath.Join(base, "cilockd", "mine.txt"), testOwnerSID, "user data")
		if lg, err := createInstallLogIn(base, id, testOwnerSID); err == nil {
			_ = lg.Close()
			t.Fatal("a log was made inside a directory a user owns")
		}
		if exists(filepath.Join(base, "cilockd", installLogsDir)) {
			t.Error("a directory was created inside the user's directory")
		}
	})
}

func TestInstallLogRefusesAnIDThatIsAPath(t *testing.T) {
	needElevated(t)
	base := tmpDir(t)
	for _, id := range []string{`..\..\evil`, `C:\Windows\x`, strings.Repeat("A", 32), ""} {
		if lg, err := createInstallLogIn(base, id, testOwnerSID); err == nil {
			_ = lg.Close()
			t.Errorf("id %q accepted", id)
		}
	}
	if ents, _ := os.ReadDir(base); len(ents) != 0 {
		t.Errorf("a refused id still touched the disk: %v", ents)
	}
	if lg, err := createInstallLogIn(base, strings.Repeat("d", 32), `S-1-5-21-1-2-3-1001)(A;;FA;;;WD`); err == nil {
		_ = lg.Close()
		t.Error("a caller SID carrying descriptor syntax was accepted")
	}
}

// ---- critical 2: install exactly the bytes UAC approved ----

func TestCapturedImageCannotBeSwappedAndItsBytesAreWhatIsInstalled(t *testing.T) {
	needElevated(t)
	d := tmpDir(t)
	a := filepath.Join(d, "a.exe")
	copySelf(t, a)
	before := sha(t, a)
	img, err := captureImage(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = img.Close() })
	// What a process running as the user can do to the path after the prompt:
	// every one of them must fail while the image is held.
	if err := os.Rename(a, a+".old"); err == nil {
		t.Fatal("the held image was renamed away")
	}
	if err := os.WriteFile(a, []byte("impostor"), 0o755); err == nil {
		t.Fatal("the held image was overwritten")
	}
	if err := os.Remove(a); err == nil {
		t.Fatal("the held image was deleted")
	}
	if sha(t, a) != before {
		t.Fatal("the image changed")
	}
	dest := filepath.Join(d, "dest", "cilock.exe")
	_ = os.Mkdir(filepath.Dir(dest), 0o700)
	src, err := img.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	if err := installVerifiedCopy(src, img.ID, dest, adminFileSDDL); err != nil {
		t.Fatal(err)
	}
	if sha(t, dest) != before {
		t.Error("the installed bytes are not the image's bytes")
	}
	if ents, _ := os.ReadDir(filepath.Dir(dest)); len(ents) != 1 {
		t.Errorf("the destination holds %d entries, want only cilock.exe", len(ents))
	}
	// A second install does not replace it, and leaves no temporary file.
	src2, _ := img.Open()
	defer func() { _ = src2.Close() }()
	if err := installVerifiedCopy(src2, img.ID, dest, adminFileSDDL); err == nil {
		t.Error("an existing cilock.exe was replaced")
	}
	if ents, _ := os.ReadDir(filepath.Dir(dest)); len(ents) != 1 || sha(t, dest) != before {
		t.Errorf("a refused install left %d entries", len(ents))
	}
}

// If some other file is handed in as the source (the attacker's file at the
// path), the identity check refuses before anything is written.
func TestInstallRefusesASourceThatIsNotTheRunningImage(t *testing.T) {
	needElevated(t)
	d := tmpDir(t)
	a, b := filepath.Join(d, "a.exe"), filepath.Join(d, "b.exe")
	copySelf(t, a)
	if err := os.WriteFile(b, []byte("impostor program"), 0o755); err != nil {
		t.Fatal(err)
	}
	img, err := captureImage(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = img.Close() })
	imp, err := os.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = imp.Close() }()
	destDir := filepath.Join(d, "dest")
	_ = os.Mkdir(destDir, 0o700)
	err = installVerifiedCopy(imp, img.ID, filepath.Join(destDir, "cilock.exe"), adminFileSDDL)
	if err == nil || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("the impostor was accepted: %v", err)
	}
	if ents, _ := os.ReadDir(destDir); len(ents) != 0 {
		t.Errorf("a refused install wrote %d entries", len(ents))
	}
}

func TestPlaceBinaryNeedsTheCapturedImage(t *testing.T) {
	needElevated(t)
	d := tmpDir(t)
	in := &Installer{service: mustServiceSID(t), roots: map[InstallRoot]string{RootProgramFiles: d}}
	_ = os.Mkdir(filepath.Join(d, "cilockd"), 0o700)
	err := in.placeBinary(PlanStep{Op: OpPlaceBinary, Root: RootProgramFiles, Path: `cilockd\cilock.exe`})
	if err == nil || !strings.Contains(err.Error(), "not captured") {
		t.Fatalf("placeBinary without an image: %v", err)
	}
	if exists(filepath.Join(d, "cilockd", "cilock.exe")) {
		t.Error("a file was written")
	}
}

// The self-removal refusal follows the file the held handle names, so an alias
// for the tree (a junction) does not hide that the running image is inside it.
func TestUninstallRefusesToRemoveTheImageItRunsFromThroughAnAlias(t *testing.T) {
	needElevated(t)
	d := tmpDir(t)
	pf := filepath.Join(d, "pf")
	real := filepath.Join(pf, "cilockd")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	copySelf(t, filepath.Join(real, "x.exe"))
	alias := filepath.Join(d, "alias")
	mustJunction(t, alias, real)
	img, err := captureImage(filepath.Join(alias, "x.exe"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = img.Close() })
	in := &Installer{Image: img, roots: map[InstallRoot]string{RootProgramFiles: pf}}
	if err := in.refuseRemovingSelf(PlanStep{Op: OpRemoveTree, Root: RootProgramFiles, Path: installDir}); err == nil {
		t.Fatalf("an uninstall from %s (really %s) was allowed to remove its own tree", alias, img.FinalPath)
	}
}

// ---- critical 3: uninstall removes only what the install record proves ----

type rig struct {
	t     *testing.T
	pf    string
	pd    string
	roots map[InstallRoot]string
	img   *SelfImage
}

func newRig(t *testing.T) *rig {
	needElevated(t)
	d := tmpDir(t)
	r := &rig{t: t, pf: filepath.Join(d, "pf"), pd: filepath.Join(d, "pd")}
	for _, p := range []string{r.pf, r.pd} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.roots = map[InstallRoot]string{RootProgramFiles: r.pf, RootProgramData: r.pd}
	self := filepath.Join(d, "self.exe")
	copySelf(t, self)
	img, err := captureImage(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = img.Close() })
	r.img = img
	return r
}

func (r *rig) state(p ...string) string {
	return filepath.Join(append([]string{r.pd, "cilockd"}, p...)...)
}
func (r *rig) files(p ...string) string {
	return filepath.Join(append([]string{r.pf, "cilockd"}, p...)...)
}

func (r *rig) installer(pre []RecordEntry) *Installer {
	return &Installer{Owner: testOwnerSID, Log: &bytes.Buffer{}, Image: r.img, roots: r.roots, checkOwner: ValidateOwnerSID, PreCreated: pre}
}

func filterPlan(keep ...string) []PlanStep {
	var steps []PlanStep
	for _, s := range WindowsInstallPlan() {
		if slices.Contains(keep, s.Op) {
			steps = append(steps, s)
		}
	}
	return steps
}

// install runs the plan's file and directory steps into the rig's folders
// (the service steps need the service control manager and run in the
// end-to-end install).
func (r *rig) install(pre []RecordEntry) *Installer {
	in := r.installer(pre)
	if err := in.Run(filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)); err != nil {
		r.t.Fatalf("install: %v\n%s", err, in.Log.(*bytes.Buffer))
	}
	return in
}

func (r *rig) uninstall(keep string) (*Installer, error) {
	in := r.installer(nil)
	in.KeepFile = keep
	err := in.Run([]PlanStep{
		{Op: OpRequireElevated},
		{Op: OpRemoveTree, Root: RootProgramFiles, Path: installDir},
		{Op: OpRemoveTree, Root: RootProgramData, Path: installDir},
	})
	return in, err
}

func (r *rig) log(in *Installer) string { return in.Log.(*bytes.Buffer).String() }

func TestInstallRecordNamesExactlyWhatTheInstallCreated(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	rec, err := readRecordAt(r.state("install.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range rec.Created {
		got = append(got, string(e.Root)+`\`+e.Path+" "+e.Kind)
	}
	want := []string{
		`ProgramData\cilockd dir`, `ProgramFiles\cilockd dir`, `ProgramFiles\cilockd\cilock.exe file`,
	}
	for _, s := range stateTrees() {
		want = append(want, `ProgramData\cilockd\`+s+` tree`)
	}
	want = append(want, `ProgramData\cilockd\install.json file`)
	slices.Sort(got)
	slices.Sort(want)
	// install-logs is made by the install log, not by the plan.
	want = slices.DeleteFunc(want, func(s string) bool { return strings.Contains(s, installLogsDir) })
	if !slices.Equal(got, want) {
		t.Errorf("record entries\n got %v\nwant %v", got, want)
	}
}

func TestUninstallRemovesWhatTheInstallMadeAndNothingElse(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	if _, err := r.uninstall(""); err != nil {
		t.Fatal(err)
	}
	if exists(r.state()) || exists(r.files()) {
		t.Errorf("the install's own trees are still there: state=%v files=%v", exists(r.state()), exists(r.files()))
	}
}

// An administrator running uninstall to clean up after an install that
// refused a user-owned directory must not delete that user's files.
func TestUninstallLeavesAUserOwnedStateDirectoryAndAForgedRecordAlone(t *testing.T) {
	r := newRig(t)
	mkdirOwnedBy(t, r.state(), testOwnerSID)
	mkdirOwnedBy(t, r.state("keys"), testOwnerSID)
	writeFileOwnedBy(t, r.state("keys", "mine.txt"), testOwnerSID, "the user's own file")
	body, err := BuildInstallRecord(testOwnerSID, []RecordEntry{
		{Root: RootProgramData, Path: `cilockd\keys`, Kind: KindTree},
		{Root: RootProgramData, Path: `cilockd\install.json`, Kind: KindFile},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFileOwnedBy(t, r.state("install.json"), testOwnerSID, body+"\n")
	// And a Program Files folder of the same name the user also owns.
	mkdirOwnedBy(t, r.files(), testOwnerSID)
	writeFileOwnedBy(t, r.files("theirs.txt"), testOwnerSID, "also theirs")

	in, err := r.uninstall("")
	if err == nil {
		t.Fatal("uninstall ran over a user-owned state directory with a forged record")
	}
	for _, p := range []string{r.state("keys", "mine.txt"), r.state("install.json"), r.files("theirs.txt")} {
		if !exists(p) {
			t.Errorf("%s was deleted", p)
		}
	}
	if !strings.Contains(r.log(in), "left in place") {
		t.Errorf("the refusal does not say what it left in place:\n%s", r.log(in))
	}
}

func TestUninstallRefusesARecordThatIsNotAdministratorsOwnOrIsALink(t *testing.T) {
	r := newRig(t)
	svc := mustServiceSID(t)
	if _, err := ensureDirStrict(r.state(), stateRootSDDL(svc), svc); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureDirStrict(r.state("keys"), "O:"+svc+"G:SYD:P(A;OICI;FA;;;"+svc+")(A;OICI;FA;;;SY)", svc); err != nil {
		t.Fatal(err)
	}
	writeFileOwnedBy(t, r.state("keys", "k"), svc, "key material")
	body, _ := BuildInstallRecord(testOwnerSID, []RecordEntry{
		{Root: RootProgramData, Path: `cilockd\keys`, Kind: KindTree},
		{Root: RootProgramData, Path: `cilockd\install.json`, Kind: KindFile},
	})
	t.Run("record owned by a user", func(t *testing.T) {
		writeFileOwnedBy(t, r.state("install.json"), testOwnerSID, body+"\n")
		if _, err := r.uninstall(""); err == nil || !exists(r.state("keys", "k")) {
			t.Fatalf("a user-owned record was obeyed (err %v)", err)
		}
		_ = os.Remove(r.state("install.json"))
	})
	t.Run("record is a link to a real record", func(t *testing.T) {
		real := filepath.Join(filepath.Dir(r.pd), "real-record.json")
		if err := createFile(real, "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)", func(w io.Writer) error { _, err := io.WriteString(w, body+"\n"); return err }); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, r.state("install.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := r.uninstall(""); err == nil || !exists(r.state("keys", "k")) {
			t.Fatalf("a record reached through a link was obeyed (err %v)", err)
		}
		_ = os.Remove(r.state("install.json"))
	})
	t.Run("state root grants a user write", func(t *testing.T) {
		writeAdminRecord(t, r.state("install.json"), body)
		sd, _ := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + svc + ")(A;;FA;;;" + testOwnerSID + ")")
		dacl, _, _ := sd.DACL()
		if err := windows.SetNamedSecurityInfo(r.state(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := r.uninstall(""); err == nil || !exists(r.state("keys", "k")) {
			t.Fatalf("a state root a user can write into was trusted (err %v)", err)
		}
	})
}

func writeAdminRecord(t *testing.T, p, body string) {
	t.Helper()
	if err := createFile(p, "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)", func(w io.Writer) error { _, err := io.WriteString(w, body+"\n"); return err }); err != nil {
		t.Fatal(err)
	}
}

// With no record, uninstall removes nothing and says what it found. With
// nothing of cilockd's there, it succeeds.
func TestUninstallWithNoRecordRefusesOrHasNothingToDo(t *testing.T) {
	r := newRig(t)
	if _, err := r.uninstall(""); err != nil {
		t.Fatalf("nothing is installed and uninstall failed: %v", err)
	}
	if err := os.MkdirAll(r.files(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.files("theirs.txt"), []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := r.uninstall("")
	if err == nil || !exists(r.files("theirs.txt")) {
		t.Fatalf("uninstall touched a folder it has no record for (err %v)", err)
	}
	if !strings.Contains(r.log(in), r.files()) {
		t.Errorf("the refusal does not name %s:\n%s", r.files(), r.log(in))
	}
}

// A junction inside a tree the record names: nothing in that tree is removed,
// and the junction's target is never touched.
func TestUninstallNeverFollowsALinkInsideARecordedTree(t *testing.T) {
	for _, kind := range []string{"junction", "file symlink", "dir symlink"} {
		t.Run(kind, func(t *testing.T) {
			r := newRig(t)
			r.install(nil)
			outside := filepath.Join(filepath.Dir(r.pd), "outside-"+strings.ReplaceAll(kind, " ", "-"))
			if err := os.Mkdir(outside, 0o700); err != nil {
				t.Fatal(err)
			}
			precious := filepath.Join(outside, "precious.txt")
			if err := os.WriteFile(precious, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := r.state("keys", "link")
			switch kind {
			case "junction":
				mustJunction(t, link, outside)
			case "file symlink":
				plantSymlink(t, link, precious, false)
			case "dir symlink":
				plantSymlink(t, link, outside, true)
			}
			in, err := r.uninstall("")
			if err == nil {
				t.Fatal("uninstall succeeded over a tree holding a link")
			}
			if b, _ := os.ReadFile(precious); string(b) != "keep" {
				t.Fatalf("the link's target was changed: %q", b)
			}
			if !exists(link) {
				t.Error("the link itself was removed (uninstall leaves a tree holding one whole)")
			}
			if !exists(r.state("install.json")) {
				t.Error("the record was removed while something was left; a rerun needs its proof")
			}
			if !strings.Contains(r.log(in), "link") {
				t.Errorf("the reason is not given:\n%s", r.log(in))
			}
		})
	}
}

// A file the install did not create is not removed, and the state directory
// that holds it stays.
func TestUninstallLeavesAFileTheInstallDidNotCreate(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	if err := os.WriteFile(r.state("notes.txt"), []byte("an administrator's note"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := r.uninstall("")
	if err == nil {
		t.Fatal("uninstall reported success with a foreign file in the state directory")
	}
	if b, _ := os.ReadFile(r.state("notes.txt")); string(b) != "an administrator's note" {
		t.Errorf("the foreign file is gone or changed: %q", b)
	}
	if exists(r.state("keys")) || exists(r.files()) {
		t.Error("what the install did create was left behind")
	}
	if !exists(r.state("install.json")) {
		t.Error("the record was removed while the state directory still held something it does not name; a retry needs its proof")
	}
	// The operator removes the note and retries: the rest goes, with the record.
	if err := os.Remove(r.state("notes.txt")); err != nil {
		t.Fatal(err)
	}
	if in, err := r.uninstall(""); err != nil {
		t.Fatalf("the retry failed: %v\n%s", err, r.log(in))
	}
	if exists(r.state()) || exists(r.files()) {
		t.Error("the retry left the install in place")
	}
	if !strings.Contains(r.log(in), "did not create") {
		t.Errorf("the reason is not given:\n%s", r.log(in))
	}
}

// A Program Files folder swapped for one a user owns, after the record was
// written, is left in place.
func TestUninstallLeavesATreeASwappedForAUserOwnedOne(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	if err := os.RemoveAll(r.files()); err != nil {
		t.Fatal(err)
	}
	mkdirOwnedBy(t, r.files(), testOwnerSID)
	writeFileOwnedBy(t, r.files("theirs.txt"), testOwnerSID, "theirs")
	in, err := r.uninstall("")
	if err == nil || !exists(r.files("theirs.txt")) {
		t.Fatalf("a user-owned replacement tree was removed (err %v)", err)
	}
	if !strings.Contains(r.log(in), testOwnerSID) {
		t.Errorf("the owner is not named:\n%s", r.log(in))
	}
}

// State only the service can open, with a read-only file, is removed by an
// administrator through the backup and restore privileges, with no change to
// its owner or descriptor first.
func TestUninstallRemovesServiceOnlyStateWithoutTakingOwnership(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	svc := mustServiceSID(t)
	sub := r.state("keys", "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(sub, "k.dat")
	writeFileOwnedBy(t, f, svc, "key")
	fp, _ := windows.UTF16PtrFromString(f)
	if err := windows.SetFileAttributes(fp, windows.FILE_ATTRIBUTE_READONLY); err != nil {
		t.Fatal(err)
	}
	sd, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + svc + ")")
	dacl, _, _ := sd.DACL()
	owner, _ := windows.StringToSid(svc)
	for _, p := range []string{f, sub, r.state("keys")} {
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(f); err == nil {
		t.Log("this token can still open the service-only file by path; the privilege path is exercised by the handle opens regardless")
	}
	in, err := r.uninstall("")
	if err != nil {
		t.Fatalf("%v\n%s", err, r.log(in))
	}
	if exists(r.state()) || exists(r.files()) {
		t.Errorf("service-only state was left: state=%v files=%v", exists(r.state()), exists(r.files()))
	}
}

// The elevated child's own log lives inside the tree uninstall removes: it
// leaves that file, and what holds it, and says so; that alone is not a
// failure, and a later install adopts the directory.
func TestUninstallKeepsItsOwnLogAndOnlyThat(t *testing.T) {
	r := newRig(t)
	svc := mustServiceSID(t)
	_ = svc
	lg, err := createInstallLogIn(r.pd, strings.Repeat("e", 32), testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	r.install(lg.Created)
	_ = lg.Close()
	rec, err := readRecordAt(r.state("install.json"))
	if err != nil || !slices.Contains(rec.Created, RecordEntry{Root: RootProgramData, Path: installDir + `\` + installLogsDir, Kind: KindDir}) {
		t.Fatalf("the record does not name the log directory the log made: %+v, %v", rec.Created, err)
	}
	lg2, err := createInstallLogIn(r.pd, strings.Repeat("f", 32), testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lg2.Close() }()
	in, err := r.uninstall(lg2.Path)
	if err != nil {
		t.Fatalf("%v\n%s", err, r.log(in))
	}
	if !exists(lg2.Path) {
		t.Error("the run's own log was removed from under it")
	}
	if exists(r.state("keys")) || exists(r.state("install.json")) || exists(r.files()) {
		t.Error("the install's other contents were left")
	}
	if exists(filepath.Join(filepath.Dir(lg2.Path), strings.Repeat("e", 32)+".log")) {
		t.Error("an earlier log was left")
	}
	// Run again with nothing but the log directory left: nothing to do, no error.
	if in2, err := r.uninstall(""); err != nil {
		t.Fatalf("a second uninstall over only an old log directory failed: %v\n%s", err, r.log(in2))
	}
}

// Install checks the state directory before it creates anything.
func TestInstallRefusesAUserOwnedStateDirectoryBeforeCreatingAnything(t *testing.T) {
	r := newRig(t)
	mkdirOwnedBy(t, r.state(), testOwnerSID)
	writeFileOwnedBy(t, r.state("mine.txt"), testOwnerSID, "mine")
	in := r.installer(nil)
	if err := in.Run(filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)); err == nil {
		t.Fatal("install adopted a user-owned state directory")
	}
	if exists(r.files()) {
		t.Error("the install created Program Files content before refusing")
	}
	if !exists(r.state("mine.txt")) || len(listAll(t, r.state())) != 1 {
		t.Errorf("the user's directory was changed: %v", listAll(t, r.state()))
	}
}

func listAll(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// An install that stops part way writes a record for what it made, so that
// uninstall removes exactly that.
func TestAnInstallThatStopsPartWayLeavesARecordUninstallCanUse(t *testing.T) {
	r := newRig(t)
	in := r.installer(nil)
	in.Image = nil // place-binary then fails, after both directories exist
	if err := in.Run(filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)); err == nil {
		t.Fatal("the install did not fail")
	}
	rec, err := readRecordAt(r.state("install.json"))
	if err != nil {
		t.Fatalf("no usable record after a failed install: %v\n%s", err, in.Log.(*bytes.Buffer))
	}
	if !slices.Contains(rec.Created, RecordEntry{Root: RootProgramFiles, Path: installDir, Kind: KindDir}) {
		t.Errorf("the record misses Program Files\\cilockd: %+v", rec.Created)
	}
	if _, err := r.uninstall(""); err != nil {
		t.Fatal(err)
	}
	if exists(r.state()) || exists(r.files()) {
		t.Error("the partial install was not removed")
	}
	// And a retry of the install is refused while a record is there.
	r2 := newRig(t)
	in2 := r2.installer(nil)
	in2.Image = nil
	_ = in2.Run(filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord))
	in3 := r2.installer(nil)
	if err := in3.Run(filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)); err == nil || !strings.Contains(err.Error(), "uninstall first") {
		t.Errorf("an install over a stopped install's record was allowed: %v", err)
	}
}

// A service that merely has the name is not stopped or deleted.
func TestForeignServiceIsNotOurs(t *testing.T) {
	r := newRig(t)
	in := r.installer(nil)
	ours := mgr.Config{BinaryPathName: `"` + r.files("cilock.exe") + `" daemon _serve`, ServiceStartName: DaemonAccount}
	if why := in.foreignReason(ours); why != "" {
		t.Errorf("the installer's own service was called foreign: %s", why)
	}
	for name, cfg := range map[string]mgr.Config{
		"other binary":  {BinaryPathName: `"C:\Windows\System32\evil.exe" daemon _serve`, ServiceStartName: DaemonAccount},
		"other args":    {BinaryPathName: `"` + r.files("cilock.exe") + `" run`, ServiceStartName: DaemonAccount},
		"other account": {BinaryPathName: ours.BinaryPathName, ServiceStartName: "LocalSystem"},
		"extra args":    {BinaryPathName: ours.BinaryPathName + " --evil", ServiceStartName: DaemonAccount},
	} {
		if in.foreignReason(cfg) == "" {
			t.Errorf("%s: a service that is not cilockd's was taken for it", name)
		}
	}
}

func TestListDirSeesEveryEntry(t *testing.T) {
	d := tmpDir(t)
	want := []string{}
	for i := 0; i < 600; i++ { // more than one 64 KiB buffer's worth
		n := strings.Repeat("n", 100) + string(rune('a'+i%26)) + strings.Repeat("0", 3-len(itoa(i))) + itoa(i)
		if err := os.WriteFile(filepath.Join(d, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		want = append(want, n)
	}
	got, err := listDirPath(d)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("listed %d entries, want %d", len(got), len(want))
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

// ---- review round: validate before changing, and never delete through a link above the entry ----

// A UAC uninstall makes its log before the plan runs. It must not first
// replace the descriptor of a state directory a user can write into.
func TestInstallLogDoesNotRewriteAStateDirectoryAUserCanWrite(t *testing.T) {
	needElevated(t)
	base := tmpDir(t)
	svc := mustServiceSID(t)
	root := filepath.Join(base, "cilockd")
	if _, err := ensureDirStrict(root, stateRootSDDL(svc), svc); err != nil {
		t.Fatal(err)
	}
	sd, _ := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + svc + ")(A;;FA;;;" + testOwnerSID + ")")
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if lg, err := createInstallLogIn(base, strings.Repeat("a", 32), testOwnerSID); err == nil {
		_ = lg.Close()
		t.Fatal("a log was made in a state directory a user can write into")
	}
	h, err := openNoFollow(root, windows.READ_CONTROL, shareAll)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	_, aces, err := securityOfHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range aces {
		found = found || a.SID == testOwnerSID
	}
	if !found {
		t.Error("the descriptor was rewritten before it was checked")
	}
	if exists(filepath.Join(root, installLogsDir)) {
		t.Error("a directory was made inside it")
	}
}

// A junction put at Program Files\cilockd after the install must not carry the
// delete of the recorded cilock.exe to another installation's file.
func TestUninstallDoesNotDeleteThroughAJunctionAboveARecordedFile(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	shared := filepath.Join(filepath.Dir(r.pd), "shared-install")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(shared, "cilock.exe")
	if err := createFile(other, adminFileSDDL, func(w io.Writer) error { _, err := io.WriteString(w, "another installation"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(r.files()); err != nil {
		t.Fatal(err)
	}
	mustJunction(t, r.files(), shared)
	in, err := r.uninstall("")
	if err == nil {
		t.Fatal("uninstall succeeded over a junction")
	}
	if b, _ := os.ReadFile(other); string(b) != "another installation" {
		t.Fatalf("the other installation's file was deleted or changed (%q)\n%s", b, r.log(in))
	}
	if !strings.Contains(r.log(in), "link") {
		t.Errorf("the reason is not given:\n%s", r.log(in))
	}
}

func TestCreateFileAtomicAppearsWholeOrNotAtAll(t *testing.T) {
	needElevated(t)
	d := tmpDir(t)
	dest := filepath.Join(d, "install.json")
	if err := createFileAtomic(dest, adminFileSDDL, []byte("whole")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "whole" {
		t.Errorf("content %q", b)
	}
	if err := createFileAtomic(dest, adminFileSDDL, []byte("second")); err == nil {
		t.Error("an existing file was replaced")
	}
	if b, _ := os.ReadFile(dest); string(b) != "whole" {
		t.Errorf("content after a refused write %q", b)
	}
	if ents, _ := os.ReadDir(d); len(ents) != 1 {
		t.Errorf("a temporary file was left: %v", ents)
	}
}

// What the unelevated parent does with the log: open the path it picked and
// read it. Run as a standard user by the harness (CILOCKD_PROBE_LOG names the
// file); it skips everywhere else.
func TestReadInstallLogAsTheCaller(t *testing.T) {
	p := os.Getenv("CILOCKD_PROBE_LOG")
	if p == "" {
		t.Skip("CILOCKD_PROBE_LOG is not set")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("probe-log-read FAILED as the caller: %v", err)
	}
	t.Logf("probe-log-read OK, %d bytes, begins %q", len(b), strings.SplitN(string(b), "\n", 2)[0])
}

// Something already removed (by an earlier, interrupted uninstall, or by hand)
// is not a failure, including a recorded file whose directory is gone too.
func TestUninstallSkipsWhatIsAlreadyGone(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	if err := os.RemoveAll(r.files()); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(r.state("keys")); err != nil {
		t.Fatal(err)
	}
	in, err := r.uninstall("")
	if err != nil {
		t.Fatalf("%v\n%s", err, r.log(in))
	}
	if exists(r.state()) || exists(r.files()) {
		t.Error("the rest of the install was not removed")
	}
	// And once more with nothing left at all.
	if in, err := r.uninstall(""); err != nil {
		t.Fatalf("a second uninstall: %v\n%s", err, r.log(in))
	}
}

// Something saved beside the recorded binary (a backup a deployment tool made,
// owned by SYSTEM) is not the install's: the binary goes, the directory and
// the backup stay, with the reason.
func TestUninstallLeavesAForeignFileBesideTheRecordedBinary(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	if err := os.WriteFile(r.files("cilock.exe.bak"), []byte("a backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := r.uninstall("")
	if err == nil {
		t.Fatal("uninstall reported success with a foreign file beside the binary")
	}
	if b, _ := os.ReadFile(r.files("cilock.exe.bak")); string(b) != "a backup" {
		t.Errorf("the backup is gone or changed: %q", b)
	}
	if exists(r.files("cilock.exe")) {
		t.Error("the recorded binary was left")
	}
	if !strings.Contains(r.log(in), "did not create") {
		t.Errorf("the reason is not given:\n%s", r.log(in))
	}
	if err := os.Remove(r.files("cilock.exe.bak")); err != nil {
		t.Fatal(err)
	}
	if in, err := r.uninstall(""); err != nil {
		t.Fatalf("the retry failed: %v\n%s", err, r.log(in))
	}
	if exists(r.state()) || exists(r.files()) {
		t.Error("the retry left the install in place")
	}
}

// A UAC uninstall leaves its log directory. After a reinstall, an uninstall
// from an elevated console (no log of its own) must still remove everything:
// the install names the directory it finds and has verified.
func TestReinstallAfterAUACUninstallRecordsTheLogDirectory(t *testing.T) {
	r := newRig(t)
	first, err := createInstallLogIn(r.pd, strings.Repeat("a", 32), testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	r.install(first.Created)
	_ = first.Close()
	second, err := createInstallLogIn(r.pd, strings.Repeat("b", 32), testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	if in, err := r.uninstall(second.Path); err != nil {
		t.Fatalf("the UAC uninstall: %v\n%s", err, r.log(in))
	}
	if !exists(second.Path) {
		t.Fatal("the UAC uninstall's own log is gone")
	}
	_ = second.Close()
	// Reinstall: the state directory and the log directory are already there.
	r.install(nil)
	rec, err := readRecordAt(r.state("install.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []RecordEntry{
		{Root: RootProgramData, Path: installDir, Kind: KindDir},
		{Root: RootProgramData, Path: installDir + `\` + installLogsDir, Kind: KindDir},
		{Root: RootProgramData, Path: InstallLogRel(strings.Repeat("b", 32)), Kind: KindFile},
	} {
		if !slices.Contains(rec.Created, want) {
			t.Errorf("the reinstall's record does not name %+v: %+v", want, rec.Created)
		}
	}
	if in, err := r.uninstall(""); err != nil {
		t.Fatalf("the console uninstall: %v\n%s", err, r.log(in))
	}
	if exists(r.state()) || exists(r.files()) {
		t.Errorf("the console uninstall left the install: state=%v files=%v", exists(r.state()), exists(r.files()))
	}
}

// A reinstall adopts only a log directory it can verify; a link, or a file
// someone else owns, in it refuses the install before anything is created.
func TestReinstallRefusesALogDirectoryItCannotVerify(t *testing.T) {
	for name, plant := range map[string]func(r *rig){
		"a link in it": func(r *rig) {
			outside := filepath.Join(filepath.Dir(r.pd), "elsewhere")
			_ = os.Mkdir(outside, 0o700)
			mustJunction(t, r.state(installLogsDir, "link"), outside)
		},
		"a file a user owns": func(r *rig) { writeFileOwnedBy(t, r.state(installLogsDir, "theirs.log"), testOwnerSID, "x") },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			lg, err := createInstallLogIn(r.pd, strings.Repeat("c", 32), testOwnerSID)
			if err != nil {
				t.Fatal(err)
			}
			_ = lg.Close()
			plant(r)
			in := r.installer(nil)
			if err := in.Run(filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)); err == nil {
				t.Fatal("the install adopted a log directory holding something it cannot verify")
			}
			if exists(r.files()) {
				t.Error("the install created Program Files content before refusing")
			}
		})
	}
}

// The uninstall that cannot finish says which item stopped it.
func TestUninstallNamesTheItemItLeft(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	if err := os.WriteFile(r.state("stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := r.uninstall("")
	if err == nil || !strings.Contains(r.log(in), "stray.txt") {
		t.Fatalf("the leftover is not named (err %v):\n%s", err, r.log(in))
	}
}

// A SYSTEM-owned file a deployment tool keeps in install-logs passes the
// adoption check but is never named, so a console uninstall leaves it, says so,
// and removes the logs it does name.
func TestUninstallKeepsADeploymentLogInTheLogDirectory(t *testing.T) {
	r := newRig(t)
	first, err := createInstallLogIn(r.pd, strings.Repeat("a", 32), testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	deploy := r.state(installLogsDir, "deployment.log")
	if err := os.WriteFile(deploy, []byte("a deployment tool's log"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.install(first.Created)
	rec, err := readRecordAt(r.state("install.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rec.Created {
		if strings.Contains(e.Path, "deployment.log") {
			t.Fatalf("the record names the deployment tool's file: %+v", e)
		}
	}
	in, err := r.uninstall("")
	if err == nil {
		t.Fatal("uninstall reported success with a foreign file in the log directory")
	}
	if b, _ := os.ReadFile(deploy); string(b) != "a deployment tool's log" {
		t.Errorf("the deployment log is gone or changed: %q", b)
	}
	if exists(r.state(installLogsDir, strings.Repeat("a", 32)+".log")) {
		t.Error("the install's own log was left")
	}
	if !strings.Contains(r.log(in), "deployment.log") {
		t.Errorf("the leftover is not named:\n%s", r.log(in))
	}
}

// A service left in place may still run from what the install made: nothing
// the record names is removed while it is.
func TestUninstallRemovesNothingWhileAForeignServiceIsLeft(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	in := r.installer(nil)
	in.foreignSvc = true
	err := in.Run([]PlanStep{
		{Op: OpRequireElevated},
		{Op: OpRemoveTree, Root: RootProgramFiles, Path: installDir},
		{Op: OpRemoveTree, Root: RootProgramData, Path: installDir},
	})
	if err == nil {
		t.Fatal("uninstall reported success")
	}
	for _, p := range []string{r.files("cilock.exe"), r.state("keys"), r.state("install.json")} {
		if !exists(p) {
			t.Errorf("%s was removed while the service is still there", p)
		}
	}
}

// The elevated child must be the program that asked for the elevation.
func TestElevatedChildMustBeTheProgramThatAsked(t *testing.T) {
	needElevated(t)
	d := tmpDir(t)
	a, b := filepath.Join(d, "a.exe"), filepath.Join(d, "b.exe")
	copySelf(t, a)
	copySelf(t, b)
	ia, err := captureImage(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ia.Close() })
	ib, err := captureImage(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ib.Close() })
	if err := ia.RequireSameAs(ia.ID.Token()); err != nil {
		t.Errorf("the same program was refused: %v", err)
	}
	if err := ia.RequireSameAs(ib.ID.Token()); err == nil {
		t.Error("a different file (another path the user redirected to) was accepted")
	}
	if err := ia.RequireSameAs(""); err == nil {
		t.Error("an elevated run with no named parent was accepted")
	}
}

// Two installs cannot interleave.
func TestInstallLockIsExclusive(t *testing.T) {
	needElevated(t)
	release, err := lockInstall()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		rel, err := lockInstall()
		if err == nil {
			rel()
		}
		done <- err
	}()
	if err := <-done; err == nil {
		t.Error("a second run took the lock while the first held it")
	}
	release()
	if rel, err := lockInstall(); err != nil {
		t.Errorf("the lock was not released: %v", err)
	} else {
		rel()
	}
}

// Install adopts nothing it did not make, and never rewrites a directory's
// descriptor over what it holds.
func TestInstallRefusesAnExistingProgramFilesDirectoryAndLeavesItAlone(t *testing.T) {
	r := newRig(t)
	if err := os.Mkdir(r.files(), 0o700); err != nil {
		t.Fatal(err)
	}
	secret := r.files("restricted.txt")
	if err := createFile(secret, "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", func(w io.Writer) error { _, err := io.WriteString(w, "admins only"); return err }); err != nil {
		t.Fatal(err)
	}
	in := r.installer(nil)
	if err := in.Run(filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("an existing Program Files directory was adopted: %v", err)
	}
	h, err := openNoFollow(r.files(), windows.READ_CONTROL, shareAll)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	_, aces, err := securityOfHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range aces {
		if a.SID == "S-1-5-32-545" {
			t.Errorf("Users was granted %#x on a directory the install did not make", a.Mask)
		}
	}
	if exists(r.state()) {
		t.Error("the state directory was made before the refusal")
	}
}

func TestInstallRefusesAnExistingStateSubdirectory(t *testing.T) {
	r := newRig(t)
	svc := mustServiceSID(t)
	if _, err := ensureDirStrict(r.state(), stateRootSDDL(svc), svc); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(r.state("keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	in := r.installer(nil)
	if err := in.Run(filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)); err == nil {
		t.Fatal("an existing keys directory was adopted")
	}
	if exists(r.files()) {
		t.Error("Program Files content was made before the refusal")
	}
}

// A refused second install in a UAC run makes a log after the record was
// written. Uninstall removes it with the rest.
func TestUninstallRemovesLogsMadeAfterTheInstall(t *testing.T) {
	r := newRig(t)
	first, err := createInstallLogIn(r.pd, strings.Repeat("a", 32), testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	r.install(first.Created)
	_ = first.Close()
	later, err := createInstallLogIn(r.pd, strings.Repeat("c", 32), testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	_ = later.Close()
	if in, err := r.uninstall(""); err != nil {
		t.Fatalf("%v\n%s", err, r.log(in))
	}
	if exists(r.state()) || exists(r.files()) {
		t.Errorf("a log made after the install kept the install in place: state=%v files=%v", exists(r.state()), exists(r.files()))
	}
}

// The harness asks for the identity token of a file the way the unelevated
// parent computes its own, to pass as --image-id. Skips without the variable.
func TestPrintImageToken(t *testing.T) {
	p := os.Getenv("CILOCKD_TOKEN_OF")
	if p == "" {
		t.Skip("CILOCKD_TOKEN_OF is not set")
	}
	img, err := captureImage(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = img.Close() }()
	t.Logf("image-token=%s", img.ID.Token())
}

// A recorded tree that is now a regular file (the directory moved aside, a
// file put in its place) is left, and so is the record.
func TestUninstallLeavesAFileWhereARecordedTreeWas(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	if err := os.RemoveAll(r.state("logs")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.state("logs"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := r.uninstall("")
	if err == nil {
		t.Fatal("uninstall reported success over a file standing where a tree was recorded")
	}
	if b, _ := os.ReadFile(r.state("logs")); string(b) != "not a directory" {
		t.Errorf("the file is gone or changed: %q", b)
	}
	if !exists(r.state("install.json")) {
		t.Error("the record was removed while something was left")
	}
	if !strings.Contains(r.log(in), "where the install made a directory") {
		t.Errorf("the reason is not given:\n%s", r.log(in))
	}
}

// A console install records no install-logs directory. A UAC run after it (a
// refused second install) makes one; the console uninstall still finishes.
func TestUninstallFinishesAfterAUACRunFollowedAConsoleInstall(t *testing.T) {
	r := newRig(t)
	r.install(nil)
	later, err := createInstallLogIn(r.pd, strings.Repeat("d", 32), testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	_ = later.Close()
	if in, err := r.uninstall(""); err != nil {
		t.Fatalf("%v\n%s", err, r.log(in))
	}
	if exists(r.state()) || exists(r.files()) {
		t.Errorf("the install was left in place: state=%v files=%v", exists(r.state()), exists(r.files()))
	}
}

// A file another tool saved in install-logs under a name of the same form, but
// without the line every cilockd log starts with, is never taken for a log: not
// named on reinstall, not removed on uninstall, listed.
func TestUninstallKeepsAHexNamedFileThatIsNotOurLog(t *testing.T) {
	r := newRig(t)
	first, err := createInstallLogIn(r.pd, strings.Repeat("a", 32), testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	theirs := r.state(installLogsDir, strings.Repeat("9", 32)+".log")
	if err := os.WriteFile(theirs, []byte("a deployment tool's data"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.install(first.Created)
	rec, err := readRecordAt(r.state("install.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rec.Created {
		if strings.Contains(e.Path, strings.Repeat("9", 32)) {
			t.Fatalf("the record names another tool's file: %+v", e)
		}
	}
	in, err := r.uninstall("")
	if err == nil {
		t.Fatal("uninstall reported success with another tool's file in the log directory")
	}
	if b, _ := os.ReadFile(theirs); string(b) != "a deployment tool's data" {
		t.Errorf("the other tool's file is gone or changed: %q", b)
	}
	if !strings.Contains(r.log(in), strings.Repeat("9", 32)) {
		t.Errorf("the leftover is not named:\n%s", r.log(in))
	}
}

// A standard user cannot create the lock's namespace, so cannot reserve the
// lock's name ahead of an administrator. The harness runs this as a standard
// user (CILOCKD_PROBE_LOCK=1); it skips elsewhere.
func TestStandardUserCannotReserveTheInstallLock(t *testing.T) {
	if os.Getenv("CILOCKD_PROBE_LOCK") == "" {
		t.Skip("CILOCKD_PROBE_LOCK is not set")
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("this probe is for a standard user")
	}
	if release, err := lockInstall(); err == nil {
		release()
		t.Fatal("probe-lock FAILED: a standard user took the install lock")
	}
	t.Log("probe-lock OK: a standard user cannot take the install lock")
}
