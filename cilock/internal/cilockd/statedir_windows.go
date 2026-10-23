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
	"path/filepath"

	"golang.org/x/sys/windows"
)

// PublicStateDir is ProgramData\cilockd\public, the world-readable directory
// the install plan creates (docs/design/cilockd/windows.md §5.3). The root
// comes from the known folder, never from %ProgramData%, which whoever
// starts the process controls.
func PublicStateDir() (string, error) {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(root, installDir, "public"), nil
}
