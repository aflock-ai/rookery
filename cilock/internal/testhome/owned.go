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

package testhome

import (
	"os"
	"path/filepath"
	"testing"
)

// OwnedDir returns t.TempDir() made readable and writable by its owner alone, by its canonical path.
// t.TempDir makes the directory with os.Mkdir(dir, 0o777), so its mode is
// whatever the umask leaves: 0755 under 022 but 0775 under Ubuntu's 0002,
// which cilock's owner-only checks correctly refuse (#24722). A test that
// hands a temp root to such a check takes it from here, so the suite gives
// the same answer under any umask and the checks stay as strict as they are.
func OwnedDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs its search bit; 0700 is owner-only
		t.Fatalf("owner-only temp directory: %v", err)
	}
	// On macOS the temp root is under /var, a symlink to /private/var, and
	// CILOCK_STATE_DIR refuses a path that traverses one (auth/statepath.go),
	// so a test that hands this to such a check takes the canonical path.
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("canonical temp directory: %v", err)
	}
	return canonical
}
