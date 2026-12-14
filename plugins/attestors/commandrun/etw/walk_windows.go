//go:build windows

// Copyright 2026 The Rookery Contributors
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

package etw

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// This file is the one place cilock, running as SYSTEM, opens a path the build's author can
// influence. A path opened whole (CreateFile on "C:\a\b\c") is looked up component by component by
// the system as it goes, and FILE_FLAG_OPEN_REPARSE_POINT spares only the LAST component: a link
// swapped in anywhere above it, between a check and the open, is followed, and a link to a share
// makes the machine authenticate to that share as SYSTEM's own account (review round 35, C1).
//
// walkOpen opens the volume root, then each component RELATIVE to the handle of the one before it
// (NtCreateFile with RootDirectory set), each with FILE_OPEN_REPARSE_POINT and a name of one
// component and no separator, so the system has no path to resolve and no link to follow: a
// component that is a reparse point is opened as itself and refused. Every handle in the chain is
// held without share-delete until the caller closes it, so a directory in the chain cannot be
// renamed or replaced while it is looked at. The final path is checked only for the volume root (a
// drive letter substituted onto a directory would open that directory): below it the walk itself is
// the proof, and comparing the opened file's long name with the asked-for path would refuse an 8.3
// alias such as C:\\Users\\RUNNER~1. TestNoPathOpensOutsideTheWalk keeps every other open
// out of the package's non-test sources.

const (
	ntFileDirectoryFile         = 0x1
	ntFileSynchronousIoNonalert = 0x20
	ntFileOpenForBackupIntent   = 0x4000
	ntFileOpenReparsePoint      = 0x200000
	ntFileOpen                  = 1
	ntObjCaseInsensitive        = 0x40

	accListTraverse = windows.SYNCHRONIZE | windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | 0x1 | 0x20 // list directory, traverse, read the descriptor
	// accFileGenericRead is FILE_GENERIC_READ spelt out: read control, data, attributes, extended
	// attributes, synchronize.
	accFileGenericRead = 0x120089

	fileAttributeReparsePoint = 0x400
	fileAttributeDirectory    = 0x10
	volumeNameNT              = 0x2
)

type walkKind int

const (
	walkAny walkKind = iota
	walkDir
	walkFile
)

type walkOpts struct {
	access uint32 // what the last component is opened for; the chain above it only traverses
	share  uint32
	kind   walkKind
}

// chain is the held handles of a walk, root first, the opened component last.
type chain struct{ hs []windows.Handle }

func (c *chain) leaf() windows.Handle { return c.hs[len(c.hs)-1] }

func (c *chain) close() {
	if c == nil {
		return
	}
	for i := len(c.hs) - 1; i >= 0; i-- {
		_ = windows.CloseHandle(c.hs[i])
	}
	c.hs = nil
}

// release takes the leaf out of the chain (the caller now owns and closes it) and closes the rest.
func (c *chain) release() windows.Handle {
	h := c.leaf()
	c.hs = c.hs[:len(c.hs)-1]
	c.close()
	return h
}

// ntOpen opens name (a whole NT path when root is 0, one component of root otherwise).
func ntOpen(root windows.Handle, name string, access, share, options uint32) (windows.Handle, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: us, Attributes: ntObjCaseInsensitive}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, 0, share, ntFileOpen,
		options|ntFileOpenForBackupIntent|ntFileOpenReparsePoint|ntFileSynchronousIoNonalert, 0, 0)
	if err != nil {
		var st windows.NTStatus
		if errors.As(err, &st) {
			return 0, st.Errno()
		}
		return 0, err
	}
	return h, nil
}

func handleAttributes(h windows.Handle) (uint32, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return 0, fmt.Errorf("GetFileInformationByHandle: %w", err)
	}
	return info.FileAttributes, nil
}

// walkOpen opens path for o, refusing any reparse point in it, a share, and a path that is not a
// plain local one. The caller closes the chain.
func walkOpen(path string, o walkOpts) (*chain, error) {
	if IsNetworkPath(path) || IsRemoteDrive(path) {
		return nil, ErrNetworkPath
	}
	root, comps, ok := SplitExtended(path)
	if !ok {
		return nil, fmt.Errorf("not an absolute local path: %q: %w", path, ErrUnsupportedPath)
	}
	globalRoot := strings.HasPrefix(strings.ToLower(root), `\\?\globalroot\`)
	if !globalRoot && len(root) >= 6 && IsRemoteDrive(root[4:6]) {
		return nil, ErrNetworkPath
	}
	if !globalRoot && len(root) >= 6 && !driveClassified(root[4:6]) {
		// Windows cannot say what the drive is (DRIVE_UNKNOWN, DRIVE_NO_ROOT_DIR): it is not shown
		// to be local, so nothing is opened on it.
		return nil, fmt.Errorf("drive %s is not one Windows can classify: %w", root[4:6], ErrUnsupportedPath)
	}
	for _, comp := range comps {
		if comp == "." || comp == ".." || strings.ContainsAny(comp, `:/`) {
			return nil, fmt.Errorf("%q in %q is not a plain name: %w", comp, path, ErrUnsupportedPath)
		}
	}
	ntRoot := `\??\` + root[4:]
	if globalRoot {
		ntRoot = root[len(`\\?\GLOBALROOT`):]
	}
	c := &chain{}
	rootAccess, rootShare := uint32(accListTraverse), uint32(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if len(comps) == 0 {
		// The root is the leaf: it gets the caller's access and share mode, as a leaf below it would.
		rootAccess, rootShare = accListTraverse|o.access, o.share
	}
	rh, err := ntOpen(0, ntRoot, rootAccess, rootShare, ntFileDirectoryFile)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", root, err)
	}
	c.hs = append(c.hs, rh)
	cur := strings.TrimSuffix(root, `\`)
	if err := verifyFinalPath(rh, root, globalRoot); err != nil {
		c.close()
		return nil, err
	}
	if len(comps) == 0 && o.kind == walkFile {
		// The volume root is the leaf, and it is a directory.
		c.close()
		return nil, fmt.Errorf("%s is a volume root: %w", root, ErrNotAFile)
	}
	for i, comp := range comps {
		cur += `\` + comp
		last := i == len(comps)-1
		access, share := uint32(accListTraverse), uint32(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
		if last {
			access, share = o.access|windows.FILE_READ_ATTRIBUTES, o.share
		}
		// No component is opened as a directory or as a non-directory: the system would refuse a
		// link of the other kind before its attributes were read (STATUS_FILE_IS_A_DIRECTORY,
		// STATUS_NOT_A_DIRECTORY), not as ErrReparsePoint. The kind is checked below, on the
		// handle, after the reparse check.
		h, err := ntOpen(c.leaf(), comp, access, share, 0)
		if err != nil {
			c.close()
			return nil, fmt.Errorf("open %s: %w", cur, err)
		}
		c.hs = append(c.hs, h)
		attrs, err := handleAttributes(h)
		if err != nil {
			c.close()
			return nil, err
		}
		if attrs&fileAttributeReparsePoint != 0 {
			c.close()
			return nil, fmt.Errorf("%s: %w", cur, ErrReparsePoint)
		}
		isDir := attrs&fileAttributeDirectory != 0
		if (!last || o.kind == walkDir) && !isDir {
			c.close()
			return nil, fmt.Errorf("%s is not a directory: %w", cur, ErrNotAFile)
		}
		if last && o.kind == walkFile && isDir {
			c.close()
			return nil, fmt.Errorf("%s is a directory: %w", cur, ErrNotAFile)
		}
	}
	return c, nil
}

// OpenFileNoReparse opens the file at path for reading, shared with readers only (a writer cannot
// tear the read), through walkOpen: no link anywhere in the path is followed, and a share or a
// mapped drive is refused. A relative path is made absolute from the process's directory first
// (lexically; nothing is looked up). The caller closes the file.
func OpenFileNoReparse(path string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	c, err := walkOpen(abs, walkOpts{access: accFileGenericRead, share: windows.FILE_SHARE_READ, kind: walkFile})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(c.release()), path), nil
}

// fileIDInfo is FILE_ID_INFO, which golang.org/x/sys/windows does not define.
type fileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

// FileIdentity names the file at path by volume serial number and file ID, read through the
// walk's handle (no link followed): two spellings of one file (an 8.3 name) give the same identity.
// The ID is FILE_ID_INFO's 128-bit one, which ReFS needs (its 64-bit index is not unique); a
// volume that has none (FAT) gets the 64-bit index, under a prefix of its own, so an identity of
// one form never equals one of the other.
func FileIdentity(path string) (string, error) {
	c, err := walkOpen(path, walkOpts{access: windows.FILE_READ_ATTRIBUTES, share: windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE, kind: walkFile})
	if err != nil {
		return "", err
	}
	defer c.close()
	var idi fileIDInfo
	err = windows.GetFileInformationByHandleEx(c.leaf(), windows.FileIdInfo, (*byte)(unsafe.Pointer(&idi)), uint32(unsafe.Sizeof(idi)))
	if err == nil {
		return fmt.Sprintf("id128:%016x:%x", idi.VolumeSerialNumber, idi.FileID), nil
	}
	if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) && !errors.Is(err, windows.ERROR_NOT_SUPPORTED) && !errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		// Only a file system that has no 128-bit id (it rejects the class) gets the 64-bit index; any
		// other failure is an error, never a weaker identity.
		return "", fmt.Errorf("GetFileInformationByHandleEx(FileIdInfo): %w", err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(c.leaf(), &info); err != nil {
		return "", fmt.Errorf("GetFileInformationByHandle: %w", err)
	}
	return fmt.Sprintf("id64:%08x:%08x%08x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}

// verifyFinalPath refuses a handle that is not at the path it was opened by. walkOpen asks it of the
// volume root only: a drive letter substituted (subst, DefineDosDevice) onto a directory opens that
// directory, and its final path names it.
func verifyFinalPath(h windows.Handle, want string, globalRoot bool) error {
	flags := uint32(0) // VOLUME_NAME_DOS | FILE_NAME_NORMALIZED
	if globalRoot {
		flags = volumeNameNT
		want = strings.TrimPrefix(want, `\\?\GLOBALROOT`)
		want = strings.TrimPrefix(want, `\\?\globalroot`)
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), flags)
	if err != nil || n == 0 || int(n) >= len(buf) {
		return fmt.Errorf("GetFinalPathNameByHandle: %v: %w", err, ErrReparsePoint)
	}
	got := windows.UTF16ToString(buf[:n])
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("the file is at %q, not %q: %w", got, want, ErrReparsePoint)
	}
	return nil
}
