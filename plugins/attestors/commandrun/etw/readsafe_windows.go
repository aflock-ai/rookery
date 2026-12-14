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
	"strings"

	"golang.org/x/sys/windows"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

const fileReadAttributes = 0x80

// ReadNoReparse reads path once, after the build, and follows no reparse point
// anywhere in it: a build can leave a path it opened pointing, through a
// symlink or a junction, at a share (the collector would then authenticate to
// it as itself) or at other bytes. Every component from the volume root down
// is opened by itself with FILE_FLAG_OPEN_REPARSE_POINT and refused if it is a
// reparse point of any kind (ErrReparsePoint), each relative to the held handle
// of the one above it (walkOpen), so no component can be swapped for a link
// between the check and the open. The file is hashed, or found to be a
// directory, through the last handle: no path is looked up again.
//
// Builds that use symlinks lose their hashes, and the loss is declared.
func ReadNoReparse(path string, hashes []cryptoutil.DigestValue) (cryptoutil.DigestSet, bool, error) {
	if IsNetworkPath(path) {
		return nil, false, errors.New("network-path: not read by the tracer")
	}
	_, comps, ok := SplitExtended(path)
	if !ok {
		return nil, false, fmt.Errorf("not an absolute local path: %q", path)
	}
	if len(comps) == 0 {
		// A volume root is a directory, but only one the walk opens: a drive letter with no volume,
		// or one Windows cannot classify, is refused there, never reported as a directory.
		c, err := walkOpen(path, walkOpts{access: fileReadAttributes, share: windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE, kind: walkDir})
		if err != nil {
			return nil, false, err
		}
		c.close()
		return nil, true, nil
	}
	// Shared with readers only: a writer could change the file between two reads of the hash and
	// sign a digest of neither version. A file open for writing fails here, as a sharing violation.
	c, err := walkOpen(path, walkOpts{access: accFileGenericRead, share: windows.FILE_SHARE_READ})
	if err != nil {
		return nil, false, err
	}
	isDir, err := isDirHandle(c.leaf())
	if err != nil || isDir {
		c.close()
		return nil, isDir, err
	}
	f := os.NewFile(uintptr(c.release()), path) // takes the handle; the chain above it is closed
	defer func() { _ = f.Close() }()
	ds, err := cryptoutil.CalculateDigestSet(f, hashes)
	return ds, false, err
}

// CheckLaunchPath refuses a command path the build's launch would follow off the
// local volume: it opens every component from the volume root down by itself with
// FILE_FLAG_OPEN_REPARSE_POINT (the walk ReadNoReparse makes, 0 SMB connections
// measured) and refuses any reparse point, a path on a share, a mapped drive, and a
// path Win32 would read as another path. It reads no content and starts nothing;
// the caller runs it as the identity the build runs as.
func CheckLaunchPath(path string) error { return checkWalk(path, false) }

// CheckLaunchDir is CheckLaunchPath for a directory (the working directory a build
// runs in): the same component walk, no link followed, a share or mapped drive
// refused, and the last component must be a directory.
func CheckLaunchDir(path string) error { return checkWalk(path, true) }

func checkWalk(path string, wantDir bool) error {
	if IsNetworkPath(path) {
		return ErrNetworkPath
	}
	_, comps, ok := SplitExtended(path)
	if !ok || (len(comps) == 0 && !wantDir) {
		return fmt.Errorf("not an absolute local file path: %q: %w", path, ErrUnsupportedPath)
	}
	if err := LaunchPathSyntax(path); err != nil {
		return err
	}
	if err := win32Interpretation(path); err != nil {
		return err
	}
	c, err := walkOpen(path, walkOpts{access: fileReadAttributes, share: windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE})
	if err != nil {
		return err
	}
	defer c.close()
	isDir, err := isDirHandle(c.leaf())
	if err != nil {
		return err
	}
	if isDir != wantDir {
		if wantDir {
			return fmt.Errorf("%s is not a directory", path)
		}
		return fmt.Errorf("%s is a directory: %w", path, ErrNotAFile)
	}
	return nil
}

// ImageOnLocalFixedVolume reports the path of the image a (suspended) process was
// created from and whether it is on a local fixed volume: the check a launch makes
// after the fact, through the process handle, in case the path walk was raced.
func ImageOnLocalFixedVolume(pid uint32) (path string, local bool, err error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false, fmt.Errorf("OpenProcess: %w", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", false, fmt.Errorf("QueryFullProcessImageName: %w", err)
	}
	path = windows.UTF16ToString(buf[:n])
	if IsNetworkPath(path) {
		return path, false, nil
	}
	if len(path) < 3 || path[1] != ':' || path[2] != '\\' {
		return path, false, nil // not a drive path: not shown to be local
	}
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil {
		return path, false, err
	}
	return path, windows.GetDriveType(root) == windows.DRIVE_FIXED, nil
}

// win32Interpretation refuses a path Win32 reads as another path than the one the
// walk checks. The walk opens each component in the extended-length namespace,
// literally; the launch is by the ordinary path, which GetFullPathNameW normalizes
// (a trailing '.' or ' ' dropped, "." and ".." folded, "/" made "\\"). If the
// two differ, ignoring case and the \\?\ prefix, the file that runs is not the
// file that was checked.
func win32Interpretation(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("%q: %v: %w", path, err, ErrPathInterpretation)
	}
	n, err := windows.GetFullPathName(p, 0, nil, nil)
	if err != nil || n == 0 {
		return fmt.Errorf("GetFullPathName(%q): %v: %w", path, err, ErrPathInterpretation)
	}
	buf := make([]uint16, n+1)
	n, err = windows.GetFullPathName(p, uint32(len(buf)), &buf[0], nil)
	if err != nil || n == 0 || int(n) >= len(buf) {
		return fmt.Errorf("GetFullPathName(%q): %v: %w", path, err, ErrPathInterpretation)
	}
	return comparePaths(path, windows.UTF16ToString(buf[:n]))
}

// comparePaths is the comparison win32Interpretation makes, on two strings.
func comparePaths(literal, win32 string) error {
	norm := func(s string) string { return strings.TrimRight(strings.TrimPrefix(s, `\\?\`), `\`) }
	if !strings.EqualFold(norm(literal), norm(win32)) {
		return fmt.Errorf("Windows reads %q as %q: %w", literal, win32, ErrPathInterpretation)
	}
	return nil
}

// isDirHandle reports whether h is a directory.
func isDirHandle(h windows.Handle) (bool, error) {
	a, err := handleAttributes(h)
	return a&fileAttributeDirectory != 0, err
}
