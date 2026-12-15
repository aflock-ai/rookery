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

//go:build windows

package cilockd

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Installer executes a WindowsInstallPlan or WindowsUninstallPlan step by step,
// so what `render` prints is what runs. It needs an elevated token and
// nothing after it: the service, not the installer, holds the keys.
type Installer struct {
	// Image is this process's own running image, captured before any work its
	// command line asked for. An install copies these bytes into Program Files
	// and no other file; there is no source path to name or to redirect.
	Image *SelfImage
	// Owner is the SID the owner pipe admits. Empty means the user of this
	// process's token.
	Owner string
	Log   io.Writer
	// PreCreated are the entries made before the plan ran (the install log's
	// directories), for the install record.
	PreCreated []RecordEntry
	// KeepFile is the run's own log. Uninstall leaves it, and what holds it.
	KeepFile string

	service string // NT SERVICE\cilockd SID, resolved at Run

	roots      map[InstallRoot]string // tests only: where the known folders are
	checkOwner func(string) error     // tests only: replaces the account lookup
	stopAfter  func(step int) bool    // tests only: the process ends after this step, as if killed

	created       []RecordEntry
	recordStep    *PlanStep
	recordWritten bool
	intentWritten bool           // the record writeIntent wrote is on disk
	rec           *InstallRecord // the verified record an uninstall works from
	left          []leftover
	foreignSvc    bool
}

// ServiceSIDFor derives the SID of NT SERVICE\<name> the way the service
// control manager does (RtlCreateServiceSid), which works before the service
// exists, so directory descriptors can name it first.
func ServiceSIDFor(name string) (string, error) {
	nt, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return "", err
	}
	buf := make([]byte, 68)
	n := uint32(len(buf))
	r, _, _ := windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlCreateServiceSid").Call(
		uintptr(unsafe.Pointer(nt)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if r != 0 {
		return "", fmt.Errorf("RtlCreateServiceSid(%s): NTSTATUS %#x", name, r)
	}
	return (*windows.SID)(unsafe.Pointer(&buf[0])).String(), nil
}

// Run executes steps in order and stops at the first failure. An uninstall
// that had to leave something in place says so for each item and fails at the
// end.
func (in *Installer) Run(steps []PlanStep) error {
	if in.Log == nil {
		in.Log = io.Discard
	}
	var err error
	if in.service, err = ServiceSIDFor(DaemonServiceName); err != nil {
		return err
	}
	if in.Owner == "" {
		if in.Owner, err = ProcessSID(); err != nil {
			return err
		}
	}
	release, err := lockInstall()
	if err != nil {
		return err
	}
	defer release()
	in.created = append([]RecordEntry(nil), in.PreCreated...)
	// Every precondition is checked before the first step changes the
	// machine, so a refusal leaves nothing behind for a retry to trip on.
	if err := in.preflight(steps); err != nil {
		return err
	}
	for i, s := range steps {
		target := s.Path
		if s.Root != "" {
			target = string(s.Root) + `\` + s.Path
		} else if s.Service != nil {
			target = s.Service.Name
		}
		_, _ = fmt.Fprintf(in.Log, "%2d %s %s\n", i+1, s.Op, target)
		if err := in.apply(s); err != nil {
			in.recordPartial()
			return fmt.Errorf("step %d (%s): %w", i+1, s.Op, err)
		}
		if in.recordStep != nil && !in.intentWritten && s.Op == OpMkdir && s.Root == RootProgramData && s.Path == installDir {
			if err := in.writeIntent(steps[i+1:]); err != nil {
				in.recordPartial()
				return fmt.Errorf("step %d (%s): recording what the install will create, before creating it: %w", i+1, s.Op, err)
			}
		}
		if in.stopAfter != nil && in.stopAfter(i) {
			return errStoppedForTest
		}
	}
	if bad := in.problems(); len(bad) > 0 {
		return fmt.Errorf("uninstall left %d item(s) in place (listed above) and removed nothing else; cilockd's install record names only what the install created", len(bad))
	}
	return nil
}

// errStoppedForTest is what Run returns when a test ends it after a step, the
// way a killed process or a reboot would: nothing after that step runs, and
// recordPartial does not either.
var errStoppedForTest = errors.New("stopped after a step, as if the process had been killed")

func (in *Installer) problems() []leftover {
	var bad []leftover
	for _, l := range in.left {
		if !l.benign {
			bad = append(bad, l)
		}
	}
	return bad
}

func (in *Installer) leave(p, reason string, benign bool) {
	in.left = append(in.left, leftover{path: p, reason: reason, benign: benign})
	_, _ = fmt.Fprintf(in.Log, "   left in place: %s (%s)\n", p, reason)
}

// path resolves a step's root and relative path.
func (in *Installer) path(s PlanStep) (string, error) {
	if base, ok := in.roots[s.Root]; ok {
		return joinUnder(base, s.Path)
	}
	return knownPath(s)
}

func joinUnder(base, rel string) (string, error) {
	if strings.Contains(rel, "..") || strings.ContainsAny(rel, "/:") {
		return "", fmt.Errorf("path %q leaves the install tree", rel)
	}
	return filepath.Join(base, filepath.FromSlash(rel)), nil
}

// preflight refuses a plan this process cannot finish or must not start: an
// install whose owner is not one user account, over a state directory a user
// planted, over a service or a record that is already there; an uninstall run
// from the cilock.exe inside a tree it removes (Windows keeps a running image
// locked, so the removal would fail after the service is already deleted), or
// whose install record is missing or is not the one the install wrote.
func (in *Installer) preflight(steps []PlanStep) error {
	var install, uninstall bool
	for i, s := range steps {
		var err error
		switch s.Op {
		case OpWriteRecord:
			install = true
			in.recordStep = &steps[i]
			check := in.checkOwner
			if check == nil {
				check = checkInstallOwner
			}
			err = check(in.Owner)
		case OpRemoveTree:
			uninstall = true
			err = in.refuseRemovingSelf(s)
		}
		if err != nil {
			return err
		}
	}
	switch {
	case install:
		return in.preflightInstall(steps)
	case uninstall:
		return in.loadUninstall()
	}
	return nil
}

func (in *Installer) stateRoot() (string, error) {
	return in.path(PlanStep{Root: RootProgramData, Path: installDir})
}

func (in *Installer) preflightInstall(steps []PlanStep) error {
	root, err := in.stateRoot()
	if err != nil {
		return err
	}
	// The install makes every directory and file in its plan itself, except the
	// state directory, which an earlier run may have left (verified below). One
	// that is already there was made by someone else: its descriptor is not
	// rewritten here (an inheritable grant would reach what it holds) and its
	// contents are not adopted. Refuse, before anything is created.
	for _, s := range steps {
		if (s.Op != OpMkdir && s.Op != OpPlaceBinary) || (s.Root == RootProgramData && s.Path == installDir) {
			continue
		}
		p, err := in.path(s)
		if err != nil {
			return err
		}
		if _, serr := os.Lstat(p); serr == nil {
			return fmt.Errorf("install: %s already exists and this install did not make it; remove it (or run cilock daemon uninstall first) and run again", p)
		}
	}
	switch _, err := in.inspectStateRoot(root); {
	case err == nil:
		rec, err := in.path(PlanStep{Root: RootProgramData, Path: installDir + `\` + recordFile})
		if err != nil {
			return err
		}
		if _, serr := os.Lstat(rec); serr == nil {
			return fmt.Errorf("install: %s is already there, from an install that is still in place or stopped part way; run cilock daemon uninstall first", rec)
		}
		if err := in.checkAdoptable(); err != nil {
			return err
		}
		// A state root with no record is one an install made and was killed
		// before it could record (writeIntent). A temporary record it left is
		// the installer's own: remove it, so the directory holds nothing this
		// install would not name and a later uninstall would have to keep.
		if err := removeStaleTemps(root, recordFile, &tree{trusted: trustedOwners(in.service)}); err != nil {
			return fmt.Errorf("install: %w; remove it and run again", err)
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return fmt.Errorf("install: %w; remove it and run again", err)
	}
	if m, s, err := openService(DaemonServiceName); err == nil {
		_ = s.Close()
		_ = m.Disconnect()
		return fmt.Errorf("install: service %s already exists; run cilock daemon uninstall first", DaemonServiceName)
	}
	return nil
}

// inspectStateRoot opens the state root without following a link and checks
// it is a directory SYSTEM or Administrators own that no one else can write
// into. It returns os.ErrNotExist when there is no such directory.
func (in *Installer) inspectStateRoot(root string) (windows.Handle, error) {
	h, err := openNoFollow(root, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, shareAll)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return 0, os.ErrNotExist
	}
	if err != nil {
		return 0, fmt.Errorf("%s cannot be opened: %w", root, err)
	}
	fail := func(format string, a ...any) (windows.Handle, error) {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf(format, a...)
	}
	attrs, err := attrsOf(h)
	if err != nil {
		return fail("%s: %v", root, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fail("%s is a link or not a directory", root)
	}
	owner, aces, err := securityOfHandle(h)
	if err != nil {
		return fail("%s: %v", root, err)
	}
	if err := CheckStateDirDescriptor(owner, aces, in.service); err != nil {
		return fail("%s: %v", root, err)
	}
	return h, nil
}

func checkInstallOwner(owner string) error {
	err := ValidateOwnerSID(owner)
	if err == nil {
		err = requireUserAccount(owner)
	}
	if err != nil {
		return fmt.Errorf("install: %w; run it as the person the agent runs as, or name them with --user", err)
	}
	return nil
}

// refuseRemovingSelf refuses an uninstall that would remove the very file this
// process runs from. The image is located by the file the held handle names,
// not by the path this process was started under, so a link or an alias for the
// tree does not hide it.
func (in *Installer) refuseRemovingSelf(s PlanStep) error {
	dir, err := in.path(s)
	if err != nil {
		return err
	}
	var exe string
	if in.Image != nil {
		exe = in.Image.FinalPath
	} else if exe, err = os.Executable(); err != nil {
		return fmt.Errorf("uninstall: locating this program: %w", err)
	}
	if h, err := openNoFollow(dir, windows.FILE_READ_ATTRIBUTES, shareAll); err == nil {
		if fp, err := finalPathOf(h); err == nil {
			dir = fp
		}
		_ = windows.CloseHandle(h)
	}
	if PathWithinTree(exe, dir) {
		return fmt.Errorf("uninstall: this cilock.exe (%s) is inside %s, which uninstall removes, and Windows keeps a running program locked; run uninstall from a cilock.exe outside that folder, such as the one you installed from", exe, dir)
	}
	return nil
}

// requireUserAccount asks Windows what the SID is: a custom domain group can
// carry any RID, so the SID's shape cannot say it is one person.
func requireUserAccount(sid string) error {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return err
	}
	_, _, kind, err := s.LookupAccount("")
	if err != nil {
		return fmt.Errorf("owner SID %s names no account on this machine: %w", sid, err)
	}
	if kind != windows.SidTypeUser {
		return fmt.Errorf("owner SID %s is not a user account (account type %d)", sid, kind)
	}
	return nil
}

func (in *Installer) subst(s string) (string, error) {
	s = strings.ReplaceAll(s, DaemonSIDPlaceholder, in.service)
	s = strings.ReplaceAll(s, OwnerSIDPlaceholder, in.Owner)
	if strings.Contains(s, OwnerSIDPlaceholder) {
		return "", fmt.Errorf("a placeholder survived substitution in %q", s)
	}
	return s, nil
}

func (in *Installer) apply(s PlanStep) error {
	switch s.Op {
	case OpRequireElevated:
		if !windows.GetCurrentProcessToken().IsElevated() {
			return errors.New("this needs an elevated prompt: approve the Windows administrator prompt, and run it again")
		}
		return errors.Join(enableTokenPrivilege("SeRestorePrivilege"), enableTokenPrivilege("SeTakeOwnershipPrivilege"), enableTokenPrivilege("SeBackupPrivilege"))
	case OpRefuseEnv:
		return refuseEnv(s.Match)
	case OpMkdir:
		sddl, err := in.subst(s.SDDL)
		if err != nil {
			return err
		}
		dir, err := in.path(s)
		if err != nil {
			return err
		}
		created, err := ensureDirStrict(dir, sddl, in.service)
		if created {
			e, _ := plannedEntry(s)
			in.created = append(in.created, e)
		}
		return err
	case OpPlaceBinary:
		return in.placeBinary(s)
	case OpWriteRecord:
		return in.writeRecord(s)
	case OpCreateService:
		return in.createService(s.Service)
	case OpStartService:
		return startService(s.Path)
	case OpStopService:
		return in.guardService(s.Path, stopService)
	case OpDeleteService:
		return in.guardService(s.Path, deleteService)
	case OpRemoveTree:
		return in.removeRecorded(s.Root)
	}
	return fmt.Errorf("unknown plan op %q", s.Op)
}

func knownPath(s PlanStep) (string, error) {
	id := windows.FOLDERID_ProgramData
	if s.Root == RootProgramFiles {
		id = windows.FOLDERID_ProgramFiles
	} else if s.Root != RootProgramData {
		return "", fmt.Errorf("unknown root %q", s.Root)
	}
	base, err := windows.KnownFolderPath(id, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	return joinUnder(base, s.Path)
}

// refuseEnv fails when the elevated caller's environment names a CILOCK*
// variable other than the experimental gate the command itself needs.
func refuseEnv(pattern string) error {
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if ok, _ := path.Match(pattern, strings.ToUpper(k)); ok && !strings.EqualFold(k, experimentalDaemonEnvName) {
			return fmt.Errorf("%s is set; an elevated install reads no CILOCK* configuration from its caller's environment. Unset it and run again", k)
		}
	}
	return nil
}

const experimentalDaemonEnvName = "CILOCK_EXPERIMENTAL_DAEMON"

func enableTokenPrivilege(name string) error {
	var luid windows.LUID
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	if err := windows.LookupPrivilegeValue(nil, n, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("opening the process token to enable %s: %w", name, err)
	}
	defer func() { _ = tok.Close() }()
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		return fmt.Errorf("enabling %s: %w", name, err)
	}
	if errors.Is(windows.GetLastError(), windows.ERROR_NOT_ALL_ASSIGNED) {
		return fmt.Errorf("the token does not hold %s", name)
	}
	return nil
}

// trustedOwners are the accounts an existing install directory may be owned
// by, and the accounts uninstall deletes for. ProgramData lets any user create
// a folder, so a directory a user planted before the install is refused, never
// adopted, and never removed.
func trustedOwners(service string) map[string]bool {
	return map[string]bool{sidSystem: true, sidAdministrators: true, service: true}
}

// createNew makes a new file with a protected descriptor and leaves it open
// for writing. It never replaces: an existing file, or a link by that name, is
// refused (CREATE_NEW).
func createNew(dest, sddl string, share uint32) (*os.File, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(dest)
	if err != nil {
		return nil, err
	}
	// FILE_FLAG_OPEN_REPARSE_POINT: a link already at this name (a dangling
	// symlink included) is the object CREATE_NEW finds and refuses, never a
	// path to follow to a file this call would then create.
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES, share, &sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("creating %s: %w", dest, err)
	}
	// What was created is a new, plain file with one name.
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("creating %s: the new file is a link, a directory or has several names (%v)", dest, err)
	}
	return os.NewFile(uintptr(h), dest), nil
}

// createFile writes content to a new file with a protected descriptor, flushes
// it to disk and closes it. It never replaces: an existing file is refused.
func createFile(dest, sddl string, write func(io.Writer) error) error {
	f, err := createNew(dest, sddl, 0)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// placeBinary installs the bytes of this process's own running image, as
// captured when the process began, and nothing else.
func (in *Installer) placeBinary(s PlanStep) error {
	dest, err := in.path(s)
	if err != nil {
		return err
	}
	if in.Image == nil {
		return errors.New("install: this process's own image was not captured at start; refusing to install bytes from a path")
	}
	src, err := in.Image.Open()
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	sddl, err := in.subst("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)")
	if err != nil {
		return err
	}
	if err := installVerifiedCopy(src, in.Image.ID, dest, sddl); err != nil {
		return err
	}
	e, _ := plannedEntry(s)
	in.created = append(in.created, e)
	return nil
}

// plannedEntry is the record entry a creating step makes: a directory is a
// tree, except the two install directories, which are removed only when
// empty; the binary is a file. Other steps create nothing.
func plannedEntry(s PlanStep) (RecordEntry, bool) {
	switch s.Op {
	case OpMkdir:
		kind := KindTree
		if s.Path == installDir {
			kind = KindDir
		}
		return RecordEntry{Root: s.Root, Path: s.Path, Kind: kind}, true
	case OpPlaceBinary:
		return RecordEntry{Root: s.Root, Path: s.Path, Kind: KindFile}, true
	}
	return RecordEntry{}, false
}

// writeIntent writes the install record as soon as the state root exists:
// what the install has made so far, then every directory and file the rest of
// the plan will make, before it makes any of them (#25420). A process killed
// or a machine rebooted part way can write nothing afterwards, so without this
// the next install refuses the directories it finds and uninstall refuses for
// want of a record. Uninstall skips an entry that is not there, and every path
// the plan names is one preflight found free, under a directory only
// administrators can write. The record step replaces this with exactly what
// was created, and so does recordPartial after a step that fails.
func (in *Installer) writeIntent(rest []PlanStep) error {
	planned := append([]RecordEntry(nil), in.created...)
	for _, s := range rest {
		if s.Op == OpWriteRecord {
			break
		}
		if e, ok := plannedEntry(s); ok && !slices.Contains(planned, e) {
			planned = append(planned, e)
		}
	}
	dest, sddl, body, err := in.renderRecord(*in.recordStep, planned)
	if err != nil {
		return err
	}
	if err := createFileAtomic(dest, sddl, []byte(body+"\n")); err != nil {
		return err
	}
	in.intentWritten = true
	return nil
}

// recordBody renders the record from the entries given (what the install has
// created, or will), with the record itself last, and refuses a body its own
// reader would refuse.
func (in *Installer) recordBody(content string, entries []RecordEntry) (string, error) {
	self := RecordEntry{Root: RootProgramData, Path: installDir + `\` + recordFile, Kind: KindFile}
	created := in.withAdopted(append([]RecordEntry(nil), entries...))
	created = append(created, self)
	list, err := json.Marshal(created)
	if err != nil {
		return "", err
	}
	if !strings.Contains(content, CreatedPlaceholder) {
		return "", fmt.Errorf("record content %q has no %s", content, CreatedPlaceholder)
	}
	body, err := in.subst(strings.ReplaceAll(content, CreatedPlaceholder, string(list)))
	if err != nil {
		return "", err
	}
	if _, err := ParseInstallRecordFull([]byte(body)); err != nil {
		return "", fmt.Errorf("refusing to write a record its own reader refuses: %w", err)
	}
	return body, nil
}

func (in *Installer) renderRecord(s PlanStep, entries []RecordEntry) (dest, sddl, body string, err error) {
	if dest, err = in.path(s); err != nil {
		return "", "", "", err
	}
	if sddl, err = in.subst(s.SDDL); err != nil {
		return "", "", "", err
	}
	if body, err = in.recordBody(s.Content, entries); err != nil {
		return "", "", "", err
	}
	return dest, sddl, body, nil
}

// writeRecord writes the record of what the install created. It replaces only
// the record writeIntent wrote in this run; any other record is refused (and
// preflight refused one before the install began).
func (in *Installer) writeRecord(s PlanStep) error {
	dest, sddl, body, err := in.renderRecord(s, in.created)
	if err != nil {
		return err
	}
	write := createFileAtomic
	if in.intentWritten {
		write = replaceFileAtomic
	}
	if err := write(dest, sddl, []byte(body+"\n")); err != nil {
		return err
	}
	in.recordWritten = true
	return nil
}

// recordPartial runs when an install step failed. If the install already made
// the state root, it writes the record for what exists so far, so that
// `uninstall` can remove exactly that. Best effort: with no state root of its
// own there is nothing it may write into, and what was created is listed.
func (in *Installer) recordPartial() {
	if in.recordStep == nil || in.recordWritten || (len(in.created) == 0 && !in.intentWritten) {
		return
	}
	root, err := in.stateRoot()
	if err != nil {
		return
	}
	h, err := in.inspectStateRoot(root)
	if err != nil {
		for _, e := range in.created {
			_, _ = fmt.Fprintf(in.Log, "   created and left in place: %s\\%s\n", e.Root, e.Path)
		}
		return
	}
	_ = windows.CloseHandle(h)
	if err := in.writeRecord(*in.recordStep); err != nil {
		for _, e := range in.created {
			_, _ = fmt.Fprintf(in.Log, "   created and left in place: %s\\%s (no record could be written: %v)\n", e.Root, e.Path, err)
		}
		if in.intentWritten {
			_, _ = fmt.Fprintln(in.Log, "   the record written when the install began still names all of it, so cilock daemon uninstall removes what is there")
		}
		return
	}
	_, _ = fmt.Fprintln(in.Log, "   the install stopped part way; it wrote the install record for what it had created, so cilock daemon uninstall removes exactly that")
}

func (in *Installer) createService(v *ServicePlan) error {
	exe, err := in.path(PlanStep{Root: RootProgramFiles, Path: installDir + `\cilock.exe`})
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	if s, err := m.OpenService(v.Name); err == nil {
		_ = s.Close()
		return fmt.Errorf("service %s already exists; run uninstall first", v.Name)
	}
	s, err := m.CreateService(v.Name, exe, mgr.Config{
		DisplayName: "cilockd", Description: "cilockd: the Pushgate signing and measuring daemon. Serves the installing user only, on a named pipe.",
		StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal, ServiceStartName: v.Account,
		SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, v.Args...)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	var actions []mgr.RecoveryAction
	for _, a := range v.FailureActions {
		kind, delay, _ := strings.Cut(a, ":")
		ra := mgr.RecoveryAction{Type: mgr.NoAction}
		if kind == "restart" {
			d, err := time.ParseDuration(delay)
			if err != nil {
				return err
			}
			ra = mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: d}
		}
		actions = append(actions, ra)
	}
	if err := s.SetRecoveryActions(actions, uint32(v.FailureResetSecs)); err != nil {
		return err
	}
	if err := setRequiredPrivileges(s, v.RequiredPrivileges); err != nil {
		return err
	}
	if v.SDDL != "" {
		sddl, err := in.subst(v.SDDL)
		if err != nil {
			return err
		}
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return fmt.Errorf("service descriptor %q: %w", sddl, err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			return err
		}
		if err := windows.SetNamedSecurityInfo(v.Name, windows.SE_SERVICE,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			return fmt.Errorf("setting the service's access list: %w", err)
		}
	}
	return setServiceEnvironment(v.Name, v.Environment)
}

func setRequiredPrivileges(s *mgr.Service, privs []string) error {
	if len(privs) == 0 {
		return errors.New("an empty required-privilege list leaves the account's defaults; name them")
	}
	var multi []uint16
	for _, p := range privs {
		u, err := windows.UTF16FromString(p)
		if err != nil {
			return err
		}
		multi = append(multi, u...)
	}
	multi = append(multi, 0)
	info := struct{ privs *uint16 }{&multi[0]}
	return windows.ChangeServiceConfig2(s.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&info)))
}

func setServiceEnvironment(name string, env []string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return k.SetStringsValue("Environment", env)
}

func waitState(s *mgr.Service, want svc.State) error {
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			return fmt.Errorf("the service stopped before it was running (exit code %d, service-specific %d); read the Application event log for cilockd", st.Win32ExitCode, st.ServiceSpecificExitCode)
		}
	}
	return fmt.Errorf("the service did not reach state %d in 30s", want)
}

func openService(name string) (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(name)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, err
	}
	return m, s, nil
}

func startService(name string) error {
	m, s, err := openService(name)
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	defer func() { _ = s.Close() }()
	if err := s.Start(); err != nil {
		return err
	}
	return waitState(s, svc.Running)
}

func stopService(name string) error {
	m, s, err := openService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	defer func() { _ = s.Close() }()
	st, err := s.Query()
	if err == nil && st.State == svc.Stopped {
		return nil
	}
	pid := st.ProcessId
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	if err := waitState(s, svc.Stopped); err != nil {
		return err
	}
	return waitProcessExit(pid)
}

// waitProcessExit waits for the process the service ran as to be gone. The
// service reports Stopped before its process exits, and the image stays
// locked until then, so an uninstall that removes files straight after the
// stop fails with access denied.
func waitProcessExit(pid uint32) error {
	if pid == 0 {
		return nil
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil // already gone
		}
		return fmt.Errorf("waiting for process %d to exit: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	ev, err := windows.WaitForSingleObject(h, 30_000)
	if err != nil {
		return err
	}
	if ev == uint32(windows.WAIT_TIMEOUT) {
		return fmt.Errorf("the cilockd process %d did not exit within 30s of the stop", pid)
	}
	return nil
}

func deleteService(name string) error {
	m, s, err := openService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	defer func() { _ = s.Close() }()
	return s.Delete()
}

// guardService runs op on the service only when it is the one this install
// created: its account and its command line are the plan's. A service that
// merely has the name is left alone and listed.
func (in *Installer) guardService(name string, op func(string) error) error {
	if in.foreignSvc {
		return nil
	}
	m, s, err := openService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	cfg, cerr := s.Config()
	_ = s.Close()
	_ = m.Disconnect()
	if cerr != nil {
		return fmt.Errorf("reading the configuration of service %s: %w", name, cerr)
	}
	if why := in.foreignReason(cfg); why != "" {
		in.foreignSvc = true
		in.leave("service "+name, why, false)
		return nil
	}
	return op(name)
}

func (in *Installer) foreignReason(cfg mgr.Config) string {
	exe, err := in.path(PlanStep{Root: RootProgramFiles, Path: installDir + `\cilock.exe`})
	if err != nil {
		return err.Error()
	}
	argv, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
	if err != nil || len(argv) != 3 || !strings.EqualFold(filepath.Clean(argv[0]), filepath.Clean(exe)) || argv[1] != daemonCmd || argv[2] != "_serve" {
		return fmt.Sprintf("its command line is %q, not cilockd's own", cfg.BinaryPathName)
	}
	if !strings.EqualFold(cfg.ServiceStartName, DaemonAccount) {
		return fmt.Sprintf("it runs as %q, not %s", cfg.ServiceStartName, DaemonAccount)
	}
	return ""
}

// loadUninstall reads and verifies the install record before uninstall
// changes anything. With no state directory and nothing else of cilockd's
// there is nothing to do; with anything of cilockd's present and no record
// that Administrators or SYSTEM wrote, uninstall refuses and removes nothing.
func (in *Installer) loadUninstall() error {
	root, err := in.stateRoot()
	if err != nil {
		return err
	}
	h, rerr := in.inspectStateRoot(root)
	rootPresent := !errors.Is(rerr, os.ErrNotExist)
	if rerr == nil {
		_ = windows.CloseHandle(h)
		rec, err := readRecordAt(filepath.Join(root, recordFile))
		if err == nil {
			in.rec = &rec
			return nil
		}
		rerr = err
		// Only the install-logs directory an earlier run left behind: nothing
		// of the install is there.
		if errors.Is(err, os.ErrNotExist) && in.onlyLogsIn(root) {
			rootPresent = false
		}
	}
	var present []string
	files, _ := in.path(PlanStep{Root: RootProgramFiles, Path: installDir})
	if _, err := os.Lstat(files); err == nil {
		present = append(present, files)
	}
	if rootPresent {
		present = append(present, root)
	}
	if m, s, err := openService(DaemonServiceName); err == nil {
		_ = s.Close()
		_ = m.Disconnect()
		present = append(present, "service "+DaemonServiceName)
	}
	if len(present) == 0 {
		return nil // nothing of cilockd's is installed
	}
	for _, p := range present {
		in.leave(p, fmt.Sprintf("no install record to prove cilockd made it: %v", rerr), false)
	}
	return fmt.Errorf("uninstall: refusing, and nothing was removed. cilockd deletes only what its own install record (written by Administrators or SYSTEM) names, and that record is not usable (%v). Remove the items listed above yourself if they are yours to remove", rerr)
}

// onlyLogsIn reports whether the state directory holds nothing but the
// install-logs directory an earlier run left behind.
func (in *Installer) onlyLogsIn(root string) bool {
	names, err := listDirPath(root)
	return err == nil && (len(names) == 0 || (len(names) == 1 && strings.EqualFold(names[0], installLogsDir)))
}

// removeRecorded removes what the verified record names under root, in the
// record's order, without following a link. Each tree is audited whole first:
// a link or an owner outside SYSTEM, Administrators and the service leaves the
// whole tree in place, with the reason. The record and the state directory
// are removed last, and only when nothing else was left, so a rerun still has
// its proof.
func (in *Installer) removeRecorded(root InstallRoot) error {
	if in.rec == nil {
		return nil
	}
	if in.foreignSvc {
		// The service named cilockd was not stopped or deleted. It may still
		// start from what this install placed, or read its state, so nothing
		// the record names is removed until that is settled.
		for _, e := range in.rec.Created {
			if e.Root == root && e.Kind == KindDir {
				if abs, err := in.path(PlanStep{Root: e.Root, Path: e.Path}); err == nil {
					in.leave(abs, "kept: service cilockd was left in place and may still use what is here; fix or remove that service, and run uninstall again", false)
				}
			}
		}
		return nil
	}
	t := &tree{trusted: trustedOwners(in.service), keep: in.KeepFile}
	for _, e := range in.removalEntries() {
		if e.Root != root {
			continue
		}
		abs, err := in.path(PlanStep{Root: e.Root, Path: e.Path})
		if err != nil {
			return err
		}
		if t.keep != "" && strings.EqualFold(abs, t.keep) {
			continue // this run's own log: the caller reads it after this command ends
		}
		isRecord := e.Root == RootProgramData && e.Path == installDir+`\`+recordFile
		last := e.Kind == KindDir || isRecord
		if last && len(in.problems()) > 0 {
			in.leave(abs, "kept: something else was left in place, and this is the proof of what is still cilockd's", false)
			continue
		}
		if e.Kind == KindFile {
			// An install killed while it wrote this file left its temporary
			// copy beside it; the entry names that file, so the copy goes too.
			if err := removeStaleTemps(filepath.Dir(abs), filepath.Base(abs), t); err != nil {
				in.leave(filepath.Dir(abs), err.Error(), false)
			}
		}
		if isRecord {
			// The record goes only when the state directory holds nothing
			// else, so a retry after a refusal still has its proof.
			if names, lerr := listDirPath(filepath.Dir(abs)); lerr == nil {
				var others []string
				for _, n := range names {
					if strings.EqualFold(n, recordFile) || (t.keep != "" && strings.EqualFold(n, installLogsDir)) {
						continue
					}
					others = append(others, n)
				}
				if len(others) > 0 {
					in.leave(abs, fmt.Sprintf("kept: the state directory still holds %d item(s) this install did not create (%s), and this is the proof of what was cilockd's", len(others), nameList(others)), false)
					continue
				}
			}
		}
		release := func() {}
		if strings.Contains(e.Path, `\`) {
			// Hold the directory above the entry while it is audited and
			// deleted: a junction put there after the install would otherwise
			// carry the delete to some other installation's file.
			rel, perr := t.holdParent(abs)
			if errors.Is(perr, errParentGone) {
				continue
			}
			if perr != nil {
				in.leave(abs, perr.Error(), false)
				continue
			}
			release = rel
		}
		switch e.Kind {
		case KindFile:
			t.fileOnly = true
			err = removeFileNoFollow(abs, t)
			t.fileOnly = false
		case KindTree:
			t.rootDirOnly = true
			if err = t.audit(abs, 0); err == nil {
				err = t.remove(abs, 0)
			} else if _, serr := os.Lstat(abs); errors.Is(serr, os.ErrNotExist) {
				err = nil
			}
			t.rootDirOnly = false
		case KindDir:
			if e.Root == RootProgramData && e.Path == installDir+`\`+installLogsDir {
				in.removeLooseLogs(abs, t)
			}
			err = in.removeEmptyDir(abs, t)
		}
		release()
		switch {
		case err == nil:
		case errors.Is(err, errKept):
			in.leave(abs, "it holds this run's own log, which you can read once this command ends", true)
		default:
			in.leave(abs, err.Error(), false)
		}
	}
	return nil
}

// removeEmptyDir removes a directory this install created, only when empty.
func (in *Installer) removeEmptyDir(abs string, t *tree) error {
	if err := t.audit(abs, 0); err != nil {
		if _, serr := os.Lstat(abs); errors.Is(serr, os.ErrNotExist) {
			return nil
		}
		return err
	}
	names, err := listDirPath(abs)
	if err != nil {
		return err
	}
	holdsLog := false
	var others []string
	for _, name := range names {
		child := filepath.Join(abs, name)
		if t.keep != "" && (strings.EqualFold(child, t.keep) || strings.EqualFold(child, filepath.Dir(t.keep))) {
			holdsLog = true
			continue
		}
		others = append(others, name)
	}
	if len(others) > 0 {
		return fmt.Errorf("not empty: it holds %d item(s) this install did not create (%s)", len(others), nameList(others))
	}
	if holdsLog {
		return errKept
	}
	return t.removeEmptyDirOnly(abs)
}

// withAdopted adds what cilockd itself made and a later run finds in place: the
// state directory, the install-logs directory a UAC run leaves behind, and each
// <id>.log in it. All were verified (owned by SYSTEM or Administrators, no one
// else able to write, not a link) before this install used them. Without them a
// reinstall over what an uninstall left would never name them, and the next
// uninstall would call the logs foreign and keep its record forever. Both
// directories are removed only when empty, and a file that is not named <id>.log
// (a deployment tool's own log, say) is never named, so never removed.
func (in *Installer) withAdopted(created []RecordEntry) []RecordEntry {
	root := RecordEntry{Root: RootProgramData, Path: installDir, Kind: KindDir}
	logs := RecordEntry{Root: RootProgramData, Path: installDir + `\` + installLogsDir, Kind: KindDir}
	if !slices.Contains(created, root) {
		created = append([]RecordEntry{root}, created...)
	}
	p, err := in.path(PlanStep{Root: RootProgramData, Path: logs.Path})
	if err != nil {
		return created
	}
	h, err := in.inspectStateRoot(p)
	if err != nil {
		return created
	}
	_ = windows.CloseHandle(h)
	if !slices.Contains(created, logs) {
		created = slices.Insert(created, slices.Index(created, root)+1, logs)
	}
	names, err := listDirPath(p)
	if err != nil {
		return created
	}
	for _, n := range names {
		if !isCilockdLog(filepath.Join(p, n)) {
			continue // not a log this installer made: never named, so never removed
		}
		e := RecordEntry{Root: RootProgramData, Path: logs.Path + `\` + n, Kind: KindFile}
		if !slices.Contains(created, e) {
			created = slices.Insert(created, slices.Index(created, logs)+1, e)
		}
	}
	return created
}

// nameList names up to five items, for a message that must say what it left.
func nameList(names []string) string {
	if len(names) > 5 {
		return strings.Join(names[:5], ", ") + fmt.Sprintf(", and %d more", len(names)-5)
	}
	return strings.Join(names, ", ")
}

// checkAdoptable refuses an install over an install-logs directory that is
// not what cilockd's own runs leave: a link, not owned by SYSTEM or
// Administrators, writable by someone else, or holding anything (a link, a
// file of another owner) that an uninstall would then have to name.
func (in *Installer) checkAdoptable() error {
	logs, err := in.path(PlanStep{Root: RootProgramData, Path: installDir + `\` + installLogsDir})
	if err != nil {
		return err
	}
	h, err := in.inspectStateRoot(logs)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("install: %w; remove it and run again", err)
	}
	_ = windows.CloseHandle(h)
	t := &tree{trusted: trustedOwners(in.service)}
	if err := t.audit(logs, 0); err != nil {
		return fmt.Errorf("install: %w; remove it and run again", err)
	}
	return nil
}

// removeLooseLogs removes the <id>.log files in the install-logs directory the
// record does not name by file: the logs of runs that came after the install
// (a refused second install, the uninstall before this one). Only the elevated
// child makes files there, by that name, in a directory only SYSTEM and
// Administrators can write, so a name of that form owned by a trusted account is
// cilockd's own log. Anything else is left and listed by the emptiness check.
func (in *Installer) removeLooseLogs(dir string, t *tree) {
	names, err := listDirPath(dir)
	if err != nil {
		return
	}
	release, err := t.holdParent(filepath.Join(dir, "x"))
	if err != nil {
		return
	}
	defer release()
	for _, n := range names {
		p := filepath.Join(dir, n)
		if !isCilockdLog(p) || (t.keep != "" && strings.EqualFold(p, t.keep)) {
			continue
		}
		t.fileOnly = true
		err := removeFileNoFollow(p, t)
		t.fileOnly = false
		if err != nil {
			in.leave(p, err.Error(), false)
		}
	}
}

// isStaleTemp reports whether name is a temporary copy of the file `of`, as
// createFileAtomic and installVerifiedCopy name one: <of>.<16 hex>.tmp.
func isStaleTemp(name, of string) bool {
	mid, ok := strings.CutPrefix(strings.ToLower(name), strings.ToLower(of)+".")
	if !ok {
		return false
	}
	mid, ok = strings.CutSuffix(mid, ".tmp")
	if !ok || len(mid) != 16 {
		return false
	}
	_, err := hex.DecodeString(mid)
	return err == nil
}

// removeStaleTemps removes from dir the temporary copies of `of` an install
// killed while writing it left behind. dir is one only Administrators (or
// SYSTEM and the service) can write, and only the installer makes a file by
// that name there, so it is the installer's own; each is removed only as a
// plain file a trusted account owns (removeFileNoFollow). A missing dir is
// nothing to do. Anything else is left for the emptiness checks to name.
func removeStaleTemps(dir, of string, t *tree) error {
	names, err := listDirPath(dir)
	if err != nil {
		if _, serr := os.Lstat(dir); errors.Is(serr, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var stale []string
	for _, n := range names {
		if isStaleTemp(n, of) {
			stale = append(stale, n)
		}
	}
	if len(stale) == 0 {
		return nil
	}
	release, err := t.holdParent(filepath.Join(dir, stale[0]))
	if err != nil {
		return err
	}
	defer release()
	for _, n := range stale {
		t.fileOnly = true
		err := removeFileNoFollow(filepath.Join(dir, n), t)
		t.fileOnly = false
		if err != nil {
			return err
		}
	}
	return nil
}

// removalEntries is the record's removal order plus the install-logs
// directory when the record does not name it: a UAC run that came after a
// console install (a refused second install, say) makes that directory, and it
// is cilockd's own (only the elevated child makes it, and it is verified before
// anything in it is removed).
func (in *Installer) removalEntries() []RecordEntry {
	order := RemovalOrder(in.rec.Created)
	logs := RecordEntry{Root: RootProgramData, Path: installDir + `\` + installLogsDir, Kind: KindDir}
	if slices.Contains(order, logs) {
		return order
	}
	if abs, err := in.path(PlanStep{Root: RootProgramData, Path: logs.Path}); err == nil {
		if _, err := os.Lstat(abs); err == nil {
			rec := RecordEntry{Root: RootProgramData, Path: installDir + `\` + recordFile, Kind: KindFile}
			i := slices.Index(order, rec)
			if i < 0 {
				i = len(order)
			}
			order = slices.Insert(order, i, logs)
		}
	}
	return order
}
