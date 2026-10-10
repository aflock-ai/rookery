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

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A page that links a sibling page and calls it unwritten ("when written",
// "coming soon") goes stale the day that page lands, and the reader is told a
// guide that exists does not (#12072, docs audit F06: the CI quickstart's
// release-gate link). This fails on a line that both marks a link as
// unwritten and links a docs page that exists.
var (
	docRelLink     = regexp.MustCompile(`\]\(((?:\.\./|\./)[^)#\s]+)(?:#[^)]*)?\)`)
	docUnwrittenRe = regexp.MustCompile(`(?i)when written|coming soon|not yet written|to be written`)
)

func TestDocsDoNotCallExistingPagesUnwritten(t *testing.T) {
	root := filepath.FromSlash("../../site/docs")
	links := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(path, ".md") || strings.HasSuffix(path, ".mdx")) {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // the test reads its own docs tree
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for n, line := range strings.Split(string(raw), "\n") {
			for _, m := range docRelLink.FindAllStringSubmatch(line, -1) {
				links++
				if !docUnwrittenRe.MatchString(line) {
					continue
				}
				target := filepath.Join(filepath.Dir(path), filepath.FromSlash(m[1]))
				for _, ext := range []string{"", ".md", ".mdx"} {
					if st, err := os.Stat(target + ext); err == nil && !st.IsDir() {
						t.Errorf("%s:%d: links %s, which exists, and calls it unwritten: %q", rel, n+1, m[1], docUnwrittenRe.FindString(line))
						break
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if links < 100 {
		t.Fatalf("only %d relative links were found in the docs; the scan is broken", links)
	}
}
