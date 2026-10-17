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
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docsBranchFetch matches a raw file fetched from a git branch: a
// raw.githubusercontent.com or github.com/<owner>/<repo>/raw URL whose ref is
// main, master or HEAD. A branch moves after the reader copied the recipe, so
// what they run is whatever the branch holds that day.
var docsBranchFetch = regexp.MustCompile(`(raw\.githubusercontent\.com/[^/\s]+/[^/\s]+|github\.com/[^/\s]+/[^/\s]+/raw)/(refs/heads/)?(main|master|HEAD)/`)

// Every published doc fetches tools and scripts at a pinned version, never
// from a branch (#12201). The supply-chain tutorial piped Trivy's install.sh
// from aquasecurity/trivy@main into a shell on the page that tells readers a
// moving ref is how the March 2026 Trivy compromise reached CI.
func TestPublishedDocsFetchNothingFromABranch(t *testing.T) {
	const root = "../../site/docs"
	var hits []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || (filepath.Ext(path) != ".md" && filepath.Ext(path) != ".mdx") {
			return nil
		}
		b, err := os.ReadFile(path) //nolint:gosec // walking the repository's own docs tree
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			if docsBranchFetch.MatchString(line) {
				hits = append(hits, fmt.Sprintf("%s:%d", strings.TrimPrefix(path, root+"/"), i+1))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if len(hits) > 0 {
		t.Fatalf("%d published doc line(s) fetch a file from a branch; pin a release and its digest:\n  %s",
			len(hits), strings.Join(hits, "\n  "))
	}
}

func TestDocsBranchFetchMatchesEveryBranchSpelling(t *testing.T) {
	for _, s := range []string{
		"curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh",
		"wget https://raw.githubusercontent.com/o/r/master/install.sh",
		"curl https://raw.githubusercontent.com/o/r/HEAD/x.sh",
		"curl https://raw.githubusercontent.com/o/r/refs/heads/main/x.sh",
		"curl -L https://github.com/o/r/raw/main/x.sh",
	} {
		if !docsBranchFetch.MatchString(s) {
			t.Errorf("not matched: %s", s)
		}
	}
	for _, s := range []string{
		"curl -sSfLO https://github.com/aquasecurity/trivy/releases/download/v0.76.0/trivy_0.76.0_Linux-64bit.tar.gz",
		"curl https://raw.githubusercontent.com/o/r/v1.2.3/install.sh",
		"curl https://raw.githubusercontent.com/o/r/531360e5d2a88e732373f1614ba99a38738538b8/install.sh",
		"[example](https://github.com/o/r/tree/main/43-trivy-attack-detection/protected-workflow.yml)",
		"curl https://raw.githubusercontent.com/o/r/maintenance/x.sh",
	} {
		if docsBranchFetch.MatchString(s) {
			t.Errorf("matched a pinned or non-fetch reference: %s", s)
		}
	}
}
