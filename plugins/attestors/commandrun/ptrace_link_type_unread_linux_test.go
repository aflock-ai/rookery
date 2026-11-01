// jade:ring local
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

//go:build linux

package commandrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A link's new name is recorded as a write only when it may be a regular
// file. A gone name is kept (nothing there for the product walk); a name
// whose type could not be read is refused, never assumed regular (#16239).
func TestLinkedRegularFileRefusesAnUnreadType(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "reg")
	if err := os.WriteFile(reg, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym")
	if err := os.Symlink(reg, sym); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	for _, tc := range []struct {
		name, path string
		want       bool
	}{
		{"regular", reg, true},
		{"symlink", sym, false},
		{"gone", filepath.Join(dir, "gone"), true},
		{"parent is a file", filepath.Join(reg, "x"), true},
		// ENAMETOOLONG: the lstat failed for a reason other than absence.
		{"type unreadable", filepath.Join(dir, strings.Repeat("n", 300)), false},
	} {
		if got := linkedRegularFile(pid, tc.path); got != tc.want {
			t.Errorf("%s: linkedRegularFile(%s) = %v, want %v", tc.name, tc.path, got, tc.want)
		}
	}
}
