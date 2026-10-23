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
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// W02: the state directory is the plan's ProgramData\cilockd\public, read
// from the known folder: setting %ProgramData% does not move it.
func TestWindowsPublicStateDirIgnoresTheEnvironment(t *testing.T) {
	want, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ProgramData", t.TempDir())
	got, err := PublicStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(want, installDir, "public") {
		t.Fatalf("PublicStateDir = %q, want under %q", got, want)
	}
	var planned bool
	for _, s := range WindowsInstallPlan() {
		planned = planned || (s.Op == OpMkdir && s.Root == RootProgramData && strings.EqualFold(filepath.Join(want, s.Path), got))
	}
	if !planned {
		t.Fatalf("the install plan creates no %s", got)
	}
}
