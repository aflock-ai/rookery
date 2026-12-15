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
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Everything the elevated installer does to a path goes through a handle it
// opened itself: opened without following a link, checked through the handle
// (attributes, owner, descriptor, identity), and then used for the read, the
// write or the delete. A path is looked at once, to open it; after that the
// path is not trusted again, because anything a user can rename or replace
// between two looks at a path is a different file the second time.
//
// Windows documents the pieces this leans on:
//   - FILE_FLAG_OPEN_REPARSE_POINT opens a reparse point itself rather than
//     what it points to (CreateFile, "File flags").
//   - A handle opened without FILE_SHARE_WRITE, FILE_SHARE_DELETE keeps every
//     other open from writing, renaming or deleting that file for as long as it
//     is held (CreateFile, dwShareMode).
//   - FILE_ID_INFO (volume serial number plus a 128-bit file ID) identifies a
//     file for as long as it exists (GetFileInformationByHandleEx, FileIdInfo).
//   - SeRestorePrivilege and SeBackupPrivilege, with FILE_FLAG_BACKUP_SEMANTICS,
//     grant the access an elevated administrator needs to open objects whose
//     descriptor names only the service (Privilege Constants).

const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

// openNoFollow opens path itself, never what it links to.
func openNoFollow(path string, access, share uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

func attrsOf(h windows.Handle) (uint32, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return 0, err
	}
	return info.FileAttributes, nil
}

// FileIdentity names one file: the volume it is on and its file ID.
type FileIdentity struct {
	Volume uint64
	ID     [16]byte
}

type fileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

func identityOfHandle(h windows.Handle) (FileIdentity, error) {
	var fid fileIDInfo
	if err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo, (*byte)(unsafe.Pointer(&fid)), uint32(unsafe.Sizeof(fid))); err != nil {
		return FileIdentity{}, fmt.Errorf("reading the file's identity: %w", err)
	}
	return FileIdentity{Volume: fid.VolumeSerialNumber, ID: fid.FileID}, nil
}

func (f FileIdentity) String() string { return fmt.Sprintf("volume %x file %x", f.Volume, f.ID) }

func finalPathOf(h windows.Handle) (string, error) {
	buf := make([]uint16, 1024)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			p := windows.UTF16ToString(buf[:n])
			if rest, ok := strings.CutPrefix(p, `\\?\UNC\`); ok {
				return `\\` + rest, nil
			}
			return strings.TrimPrefix(p, `\\?\`), nil
		}
		buf = make([]uint16, n+1)
	}
}

func aclToACEs(acl *windows.ACL) ([]pipeACE, error) {
	var aces []pipeACE
	if acl == nil {
		return nil, nil
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, err
		}
		// Only these ACE types share the layout read here; an object ACE puts
		// the SID elsewhere, so refuse one rather than misread whose it is.
		switch ace.Header.AceType {
		case aceAccessAllowed, 1, 9, 10:
		default:
			return nil, fmt.Errorf("an ACE of type %d is not one this installer reads", ace.Header.AceType)
		}
		aces = append(aces, pipeACE{Type: ace.Header.AceType, Flags: ace.Header.AceFlags, Mask: uint32(ace.Mask),
			SID: (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()})
	}
	return aces, nil
}

// securityOfHandle returns the owner SID and the ACEs of an open object.
func securityOfHandle(h windows.Handle) (string, []pipeACE, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", nil, err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "", nil, fmt.Errorf("no owner: %v", err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return "", nil, fmt.Errorf("no DACL, which grants everyone access: %v", err)
	}
	aces, err := aclToACEs(acl)
	return owner.String(), aces, err
}

func ownerOfHandle(h windows.Handle) (string, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "", fmt.Errorf("no owner: %v", err)
	}
	return owner.String(), nil
}

// ---- the running image ----

// SelfImage is the file Windows started this process from, opened by the
// process itself before it did anything its command line asked for, and held
// open so nothing can write, rename or delete it afterwards. Install copies
// these bytes into Program Files, and no others: the path of the image can be
// pointed elsewhere after the administrator prompt, the file this handle names
// cannot.
type SelfImage struct {
	h         windows.Handle
	ID        FileIdentity
	FinalPath string
}

var procReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// CaptureSelfImage opens this process's own image. Call it first thing in the
// elevated child, before argument-driven work.
func CaptureSelfImage() (*SelfImage, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locating this program: %w", err)
	}
	return captureImage(exe)
}

func captureImage(path string) (*SelfImage, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Read access, shared with readers only: while this handle is open no one
	// can open the file for writing, rename it or delete it.
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("opening this program's own file %s: %w", path, err)
	}
	id, err := identityOfHandle(h)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	fp, err := finalPathOf(h)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &SelfImage{h: h, ID: id, FinalPath: fp}, nil
}

// Close releases the hold on the image.
func (s *SelfImage) Close() error {
	if s == nil || s.h == 0 {
		return nil
	}
	h := s.h
	s.h = 0
	return windows.CloseHandle(h)
}

// Open returns a read handle on the same file object, made from the held
// handle and not from any path (ReOpenFile).
func (s *SelfImage) Open() (*os.File, error) {
	if s == nil || s.h == 0 {
		return nil, errors.New("the running image was not captured")
	}
	r, _, e := procReOpenFile.Call(uintptr(s.h), uintptr(windows.GENERIC_READ), uintptr(windows.FILE_SHARE_READ), 0)
	if windows.Handle(r) == windows.InvalidHandle {
		return nil, fmt.Errorf("reopening this program's own file: %w", e)
	}
	return os.NewFile(r, "cilock.exe"), nil
}

// installVerifiedCopy writes the bytes of src to dest and nothing else. src
// must be the file want names, or nothing is written. The copy goes to a
// temporary file in dest's own (administrator-owned) directory, is flushed and
// read back, and only a copy whose hash equals the hash of what was read is
// renamed into place; the rename fails if dest exists.
func installVerifiedCopy(src *os.File, want FileIdentity, dest, sddl string) (err error) {
	got, err := identityOfHandle(windows.Handle(src.Fd()))
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("install: the file to copy (%s) is not the program Windows started (%s); nothing was written", got, want)
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := dest + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	read := sha256.New()
	var n int64
	if err := createFile(tmp, sddl, func(w io.Writer) error {
		var cerr error
		n, cerr = io.Copy(io.MultiWriter(w, read), src)
		return cerr
	}); err != nil {
		return err
	}
	back, err := os.Open(tmp) //nolint:gosec // the temporary file this function just made, in an administrator-owned directory
	if err != nil {
		return err
	}
	written := sha256.New()
	m, err := io.Copy(written, back)
	_ = back.Close()
	if err != nil {
		return err
	}
	if m != n || hex.EncodeToString(written.Sum(nil)) != hex.EncodeToString(read.Sum(nil)) {
		return fmt.Errorf("install: the copy on disk (%d bytes, sha256 %x) is not what was read (%d bytes, sha256 %x); not installed", m, written.Sum(nil), n, read.Sum(nil))
	}
	from, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dest)
	if err != nil {
		return err
	}
	// No MOVEFILE_REPLACE_EXISTING: an existing file is refused, never replaced.
	if err := windows.MoveFileEx(from, to, 0); err != nil {
		return fmt.Errorf("installing %s: %w", dest, err)
	}
	return nil
}

// ---- the install log ----

// InstallLog is the file the elevated child writes its steps to. It is made by
// the elevated child itself, under an administrator-owned directory, never at
// a path the unelevated caller chose or can write.
type InstallLog struct {
	*os.File
	Path string
	// Created lists what this call created (directories and the log file), for the install record.
	Created []RecordEntry
}

// CreateInstallLog makes ProgramData\cilockd\install-logs\<id>.log. The caller
// SID gets read access to this one file and nothing else.
func CreateInstallLog(id, callerSID string) (*InstallLog, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return nil, err
	}
	return createInstallLogIn(base, id, callerSID)
}

func createInstallLogIn(base, id, callerSID string) (*InstallLog, error) {
	if err := ValidateLogID(id); err != nil {
		return nil, err
	}
	// The SID goes into a descriptor string: take only what parses as one SID
	// and write it back out in its own canonical form.
	sid, err := windows.StringToSid(callerSID)
	if err != nil {
		return nil, fmt.Errorf("caller SID %q: %w", callerSID, err)
	}
	callerSID = sid.String()
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("the install log is made by the elevated process")
	}
	if err := errors.Join(enableTokenPrivilege("SeRestorePrivilege"), enableTokenPrivilege("SeTakeOwnershipPrivilege"), enableTokenPrivilege("SeBackupPrivilege")); err != nil {
		return nil, err
	}
	service, err := ServiceSIDFor(DaemonServiceName)
	if err != nil {
		return nil, err
	}
	var created []RecordEntry
	root := filepath.Join(base, installDir)
	// An existing directory is verified and left exactly as it is: re-applying
	// the plan's descriptor first would turn a state directory a user could
	// write into into one that looks right, before anything checks it.
	c, err := ensureDirStrict(root, stateRootSDDL(service), service)
	if err != nil {
		return nil, fmt.Errorf("install log: %w", err)
	}
	if c {
		created = append(created, RecordEntry{Root: RootProgramData, Path: installDir, Kind: KindDir})
	}
	dir := filepath.Join(root, installLogsDir)
	c, err = ensureDirStrict(dir, "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", service)
	if err != nil {
		return nil, fmt.Errorf("install log: %w", err)
	}
	if c {
		created = append(created, RecordEntry{Root: RootProgramData, Path: installDir + `\` + installLogsDir, Kind: KindDir})
	}
	path := filepath.Join(dir, id+".log")
	f, err := createNew(path, "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;"+callerSID+")", windows.FILE_SHARE_READ)
	if err != nil {
		return nil, err
	}
	// The first bytes say whose log this is. Uninstall removes a log it did not
	// record only if it starts with this line, so a file another tool saved in
	// the directory under a name of the same form is never taken for one.
	if _, err := io.WriteString(f, installLogMagic); err != nil {
		_ = f.Close()
		return nil, err
	}
	created = append(created, RecordEntry{Root: RootProgramData, Path: InstallLogRel(id), Kind: KindFile})
	return &InstallLog{File: f, Path: path, Created: created}, nil
}

// InstallLogPath is where the elevated child puts the log named id, for the
// unelevated parent to read after the child exits.
func InstallLogPath(id string) (string, error) {
	if err := ValidateLogID(id); err != nil {
		return "", err
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, InstallLogRel(id)), nil
}

// ---- removal that follows nothing ----

type leftover struct {
	path, reason string
	benign       bool // this run's own log: expected, not a failure
}

var errKept = errors.New("holds this run's own log")

// errParentGone: the directory above a recorded entry is not there, so the
// entry is not either; there is nothing to remove.
var errParentGone = errors.New("the directory above it is already gone")

type tree struct {
	trusted map[string]bool
	keep    string // a file inside the tree to leave alone (the running log)
	// fileOnly refuses a directory: the entry is a file the install made.
	fileOnly bool
	// rootDirOnly refuses a file at the root of the walk: the entry is a
	// directory the install made, and something else is there now.
	rootDirOnly bool
}

const maxTreeDepth = 32

// audit walks path and refuses on the first object that is a reparse point or
// is owned by anyone but a trusted account. It changes nothing.
func (t *tree) audit(path string, depth int) error {
	if depth > maxTreeDepth {
		return fmt.Errorf("%s is nested deeper than an install makes it", path)
	}
	h, err := openNoFollow(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY, shareAll)
	if err != nil {
		return fmt.Errorf("cannot open %s: %w", path, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	attrs, err := attrsOf(h)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a link (reparse point), which uninstall never follows or removes", path)
	}
	owner, err := ownerOfHandle(h)
	if err != nil {
		return fmt.Errorf("cannot read the owner of %s: %w", path, err)
	}
	if !t.trusted[owner] {
		return fmt.Errorf("%s is owned by %s, not by SYSTEM, Administrators or the cilockd service", path, owner)
	}
	if depth == 0 && t.rootDirOnly && attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%s is a file, where the install made a directory; not removing it", path)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return nil
	}
	names, err := listDir(h)
	if err != nil {
		return fmt.Errorf("cannot list %s: %w", path, err)
	}
	for _, name := range names {
		if err := t.audit(filepath.Join(path, name), depth+1); err != nil {
			return err
		}
	}
	return nil
}

// remove deletes path and everything under it, handle by handle. Each object
// is opened without following a link and without sharing write or delete, is
// checked again through that handle, and is deleted through that same handle,
// so a swap after the audit meets a refusal, not a delete.
func (t *tree) remove(path string, depth int) error {
	if depth > maxTreeDepth {
		return fmt.Errorf("%s is nested deeper than an install makes it", path)
	}
	h, err := openNoFollow(path, windows.DELETE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES|windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot open %s for removal: %w", path, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	attrs, err := attrsOf(h)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s became a link (reparse point) during the removal; not removing it", path)
	}
	owner, err := ownerOfHandle(h)
	if err != nil {
		return err
	}
	if !t.trusted[owner] {
		return fmt.Errorf("%s is owned by %s, not by SYSTEM, Administrators or the cilockd service", path, owner)
	}
	var kept error
	if depth == 0 && t.rootDirOnly && attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%s is a file, where the install made a directory; not removing it", path)
	}
	if t.fileOnly && attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return fmt.Errorf("%s is a directory, where the install made a file", path)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		names, err := listDir(h)
		if err != nil {
			return fmt.Errorf("cannot list %s: %w", path, err)
		}
		for _, name := range names {
			child := filepath.Join(path, name)
			if t.keep != "" && strings.EqualFold(child, t.keep) {
				kept = errKept
				continue
			}
			if err := t.remove(child, depth+1); err != nil {
				if errors.Is(err, errKept) {
					kept = errKept
					continue
				}
				return err
			}
		}
		if kept != nil {
			return kept
		}
	}
	return deleteByHandle(h)
}

type dispositionInfoEx struct{ Flags uint32 }
type dispositionInfo struct{ DeleteFile byte }

// deleteByHandle marks the open object for deletion. The POSIX-semantics form
// removes the name at once and ignores a read-only attribute (FILE_DISPOSITION_INFO_EX);
// hosts that predate it take the plain form.
func deleteByHandle(h windows.Handle) error {
	fx := dispositionInfoEx{Flags: windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS | windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE}
	err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&fx)), uint32(unsafe.Sizeof(fx)))
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) && !errors.Is(err, windows.ERROR_NOT_SUPPORTED) && !errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		return err
	}
	f := dispositionInfo{DeleteFile: 1}
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&f)), uint32(unsafe.Sizeof(f)))
}

// removeFileNoFollow deletes one regular file that a trusted account owns.
func removeFileNoFollow(path string, t *tree) error {
	if err := t.audit(path, 0); err != nil {
		if _, serr := os.Lstat(path); errors.Is(serr, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return t.remove(path, 0)
}

// listDir names the entries of an open directory, through the handle. A
// directory whose descriptor names only the service cannot be listed by path
// even by an administrator; a handle opened with backup semantics under
// SeBackupPrivilege can (FILE_FULL_DIR_INFO, GetFileInformationByHandleEx).
func listDir(h windows.Handle) ([]string, error) {
	const nameOffset = 68 // FILE_FULL_DIR_INFO.FileName
	var names []string
	buf := make([]byte, 64<<10)
	class := uint32(windows.FileFullDirectoryRestartInfo)
	for {
		err := windows.GetFileInformationByHandleEx(h, class, &buf[0], uint32(len(buf)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		class = windows.FileFullDirectoryInfo
		for off := uint32(0); ; {
			next := *(*uint32)(unsafe.Pointer(&buf[off]))
			n := *(*uint32)(unsafe.Pointer(&buf[off+60]))
			name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[off+nameOffset])), n/2))
			if name != "." && name != ".." {
				names = append(names, name)
			}
			if next == 0 {
				break
			}
			off += next
		}
	}
}

// listDirPath lists a directory opened without following a link.
func listDirPath(path string) ([]string, error) {
	h, err := openNoFollow(path, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES, shareAll)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return listDir(h)
}

// ensureDirStrict creates dir with the descriptor sddl, or verifies an
// existing one without changing it: not a link, owned by SYSTEM or
// Administrators, and writable by no one else but the service.
func ensureDirStrict(dir, sddl, service string) (created bool, err error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return false, fmt.Errorf("descriptor %q: %w", sddl, err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false, err
	}
	err = windows.CreateDirectory(p, &sa)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return false, err
	}
	h, err := openNoFollow(dir, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, shareAll)
	if err != nil {
		return false, fmt.Errorf("%s exists and cannot be opened to check it: %w", dir, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	attrs, err := attrsOf(h)
	if err != nil {
		return false, err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return false, fmt.Errorf("%s is a link or not a directory; refusing to adopt it", dir)
	}
	owner, aces, err := securityOfHandle(h)
	if err != nil {
		return false, fmt.Errorf("%s: %w", dir, err)
	}
	if err := CheckStateDirDescriptor(owner, aces, service); err != nil {
		return false, fmt.Errorf("%s exists and is not the directory the install makes: %w; remove it and run again", dir, err)
	}
	return false, nil
}

// holdParent opens the directory that holds a recorded entry without following
// a link, checks it is a directory a trusted account owns, and keeps it open
// sharing read only, so it cannot be renamed or replaced (by a junction, say)
// while the entry under it is audited and deleted. Call the returned function
// when done.
func (t *tree) holdParent(child string) (func(), error) {
	parent := filepath.Dir(child)
	h, err := openNoFollow(parent, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil, errParentGone
	}
	if err != nil {
		return nil, err
	}
	fail := func(format string, a ...any) (func(), error) {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf(format, a...)
	}
	attrs, err := attrsOf(h)
	if err != nil {
		return fail("%s: %v", parent, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fail("%s, which holds %s, is a link (reparse point) or not a directory; nothing under it is touched", parent, filepath.Base(child))
	}
	owner, err := ownerOfHandle(h)
	if err != nil {
		return fail("%s: %v", parent, err)
	}
	if !t.trusted[owner] {
		return fail("%s, which holds %s, is owned by %s, not by SYSTEM, Administrators or the cilockd service", parent, filepath.Base(child), owner)
	}
	return func() { _ = windows.CloseHandle(h) }, nil
}

// createFileAtomic writes a file that appears under its name only whole: it is
// written, flushed and read back as a temporary file in the same directory,
// then renamed into place without replacing anything.
func createFileAtomic(dest, sddl string, body []byte) error {
	return writeFileAtomic(dest, sddl, body, false)
}

// replaceFileAtomic is createFileAtomic over a file this run wrote itself (the
// install record's first form, writeIntent): the rename replaces it, so a
// reader sees the old record or the new one, never neither.
func replaceFileAtomic(dest, sddl string, body []byte) error {
	return writeFileAtomic(dest, sddl, body, true)
}

func writeFileAtomic(dest, sddl string, body []byte, replace bool) (err error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := dest + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err := createFile(tmp, sddl, func(w io.Writer) error { _, err := w.Write(body); return err }); err != nil {
		return err
	}
	back, err := os.ReadFile(tmp) //nolint:gosec // the temporary file this function just made, in an administrator-owned directory
	if err != nil {
		return err
	}
	if sha256.Sum256(back) != sha256.Sum256(body) {
		return fmt.Errorf("the file written to %s is not what was meant to be written", tmp)
	}
	from, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dest)
	if err != nil {
		return err
	}
	var flags uint32
	if replace {
		flags = windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH
	}
	if err := windows.MoveFileEx(from, to, flags); err != nil {
		return fmt.Errorf("creating %s: %w", dest, err)
	}
	return nil
}

// removeEmptyDirOnly deletes one directory through a checked handle and
// nothing under it: the delete fails if anything has been put in since the
// listing, so a file added in between is never removed.
func (t *tree) removeEmptyDirOnly(path string) error {
	h, err := openNoFollow(path, windows.DELETE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot open %s for removal: %w", path, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	attrs, err := attrsOf(h)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%s is a link or not a directory; not removing it", path)
	}
	owner, err := ownerOfHandle(h)
	if err != nil {
		return err
	}
	if !t.trusted[owner] {
		return fmt.Errorf("%s is owned by %s, not by SYSTEM, Administrators or the cilockd service", path, owner)
	}
	if err := deleteByHandle(h); err != nil {
		if errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) {
			return fmt.Errorf("not empty: something was put in it after it was listed")
		}
		return err
	}
	return nil
}

// Token is the identity as one argument that survives a command line.
func (f FileIdentity) Token() string { return fmt.Sprintf("%x:%x", f.Volume, f.ID) }

// RequireSameAs refuses unless the image this process captured is the one the
// unelevated parent captured and named (its Token), so a path redirected
// between the parent's start and the elevated child's start installs nothing.
func (s *SelfImage) RequireSameAs(parentToken string) error {
	if parentToken == "" {
		return errors.New("the elevated run was not told which program asked for it; refusing")
	}
	if s == nil {
		return errors.New("the running image was not captured")
	}
	if s.ID.Token() != parentToken {
		return fmt.Errorf("the program that was elevated (%s) is not the one that asked for the elevation (%s); refusing", s.ID.Token(), parentToken)
	}
	return nil
}

// installLogMagic begins every log the elevated child makes.
const installLogMagic = "cilockd install log v1\n"

// isCilockdLog reports whether the file at path is a log this installer made:
// named <id>.log, not a link, and beginning with installLogMagic. It reads
// through a handle opened without following a link.
func isCilockdLog(path string) bool {
	if !logFileRE.MatchString(filepath.Base(path)) {
		return false
	}
	h, err := openNoFollow(path, windows.GENERIC_READ, shareAll)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(h), path)
	defer func() { _ = f.Close() }()
	attrs, err := attrsOf(h)
	if err != nil || attrs&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return false
	}
	buf := make([]byte, len(installLogMagic))
	n, _ := io.ReadFull(f, buf)
	return string(buf[:n]) == installLogMagic
}
