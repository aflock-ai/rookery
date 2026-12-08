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
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// InstallRecordPath is ProgramData\cilockd\install.json, from the known folder.
func InstallRecordPath() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, installDir, recordFile), nil
}

// ReadInstallOwner returns the SID the install recorded as the one the owner
// pipe serves, after checking that Administrators or SYSTEM own the file and
// no one else can write it.
func ReadInstallOwner() (string, error) {
	p, err := InstallRecordPath()
	if err != nil {
		return "", err
	}
	r, err := readRecordAt(p)
	if err != nil {
		return "", err
	}
	return r.OwnerSID, nil
}

const maxRecordBytes = 64 << 10

// readRecordAt opens the record once, without following a link, checks the
// open file's owner and descriptor through that handle, and reads the bytes
// from the same handle, so the file checked is the file read. It shares the
// file for reading only while it does.
func readRecordAt(p string) (InstallRecord, error) {
	h, err := openNoFollow(p, windows.GENERIC_READ, windows.FILE_SHARE_READ)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return InstallRecord{}, fmt.Errorf("install record %s: %w", p, os.ErrNotExist)
		}
		return InstallRecord{}, fmt.Errorf("install record %s: %w", p, err)
	}
	f := os.NewFile(uintptr(h), p)
	defer func() { _ = f.Close() }()
	attrs, err := attrsOf(h)
	if err != nil {
		return InstallRecord{}, err
	}
	if attrs&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return InstallRecord{}, fmt.Errorf("install record %s is a link or a directory", p)
	}
	owner, aces, err := securityOfHandle(h)
	if err != nil {
		return InstallRecord{}, fmt.Errorf("install record %s: %w", p, err)
	}
	if err := CheckRecordDescriptor(owner, aces); err != nil {
		return InstallRecord{}, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	if err != nil {
		return InstallRecord{}, err
	}
	if len(b) > maxRecordBytes {
		return InstallRecord{}, fmt.Errorf("install record %s is larger than %d bytes", p, maxRecordBytes)
	}
	return ParseInstallRecordFull(b)
}

// readInstallOwnerAt is the owner of the record at p.
func readInstallOwnerAt(p string) (string, error) {
	r, err := readRecordAt(p)
	if err != nil {
		return "", err
	}
	return r.OwnerSID, nil
}
