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
	"golang.org/x/sys/windows"
)

// IsRemoteDrive says whether path starts with a drive letter mapped to a
// network share (net use Z: \\server\share). Such a path is a share under a
// local-looking name: opening it authenticates to the server.
func IsRemoteDrive(path string) bool {
	if len(path) < 2 || path[1] != ':' {
		return false
	}
	root, err := windows.UTF16PtrFromString(path[:2] + `\`)
	if err != nil {
		return false
	}
	return windows.GetDriveType(root) == windows.DRIVE_REMOTE
}

// driveClassified says whether Windows can say what kind of drive path's drive letter is:
// false for DRIVE_UNKNOWN and DRIVE_NO_ROOT_DIR, which a walk refuses rather than reading as local.
func driveClassified(path string) bool {
	if len(path) < 2 || path[1] != ':' {
		return false
	}
	root, err := windows.UTF16PtrFromString(path[:2] + `\`)
	if err != nil {
		return false
	}
	switch windows.GetDriveType(root) {
	case windows.DRIVE_UNKNOWN, windows.DRIVE_NO_ROOT_DIR:
		return false
	}
	return true
}
