// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestEveryEnrollRemedyNamesTheTenant holds every message cilock prints that
// tells someone to run `cilock enroll agent` to a command that still works
// once an enrollment with no expected tenant is refused (#25433): each names
// --tenant. It reads the module's own non-test Go source, line by line, and
// skips comments and `--help`, so a new remedy written the old way turns this
// red where it is added.
func TestEveryEnrollRemedyNamesTheTenant(t *testing.T) {
	root := ".." // the cilock module
	var bare []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || name == "node_modules" || (strings.HasPrefix(name, ".") && path != root) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || !strings.Contains(line, "cilock enroll agent") {
				continue
			}
			if strings.Contains(line, "cilock enroll agent --help") || strings.Contains(line, "--tenant") {
				continue
			}
			bare = append(bare, path+":"+strconv.Itoa(i+1)+": "+trimmed)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bare) == 0 {
		return
	}
	t.Errorf("%d message(s) tell someone to run `cilock enroll agent` without --tenant, which cilock now refuses:\n  %s",
		len(bare), strings.Join(bare, "\n  "))
}
