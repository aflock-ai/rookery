// jade:ring local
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

package commandrun

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The fanotify handler takes an event read before SetBuildPgid as the build's
// only when its group leader is cilock's child and leads its own group
// (fanotify.preStartNotBuild, #15892). That is sound only while the build is
// the one child cilock starts as a process-group or session leader: any other
// such child would pass the same test. So no rookery code but
// configureProcessReaping may make a child a group or session leader.
func TestOnlyTheBuildIsStartedAsAGroupLeader(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "plugins", "attestors", "commandrun")); err != nil {
		t.Fatalf("rookery root not found at %s: %v", root, err)
	}
	leaderRe := regexp.MustCompile(`\bSet(pgid|sid)\s*(=|:)\s*true\b|\b(unix|syscall)\.Set(pgid|sid)\(`)
	allowed := filepath.Join("plugins", "attestors", "commandrun", "process_reaping_unix.go")
	var found []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "node_modules" || n == ".git" || n == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path) //nolint:gosec // walking our own source tree
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if leaderRe.MatchString(line) && rel != allowed {
				found = append(found, rel+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("a child other than the build is started as a group or session leader; the fanotify pre-start gate would take its events as the build's:\n%s", strings.Join(found, "\n"))
	}
}
