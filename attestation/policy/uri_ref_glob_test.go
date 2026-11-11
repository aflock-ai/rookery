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

package policy

import "testing"

// TestURIGlobRefPin: a URI glob that names a ref ("…/workflows/*@refs/heads/main")
// pins that ref. Before, '*' crossed '@' and the comparison was case-folded,
// so anyone who could push a branch named "evil@refs/heads/main", or "MAIN",
// got a Fulcio certificate the main-only constraint accepted.
func TestURIGlobRefPin(t *testing.T) {
	const wf = "https://github.com/org/repo/.github/workflows/"
	cases := []struct {
		name    string
		pattern string
		value   string
		ok      bool
	}{
		{"the pinned ref", wf + "*@refs/heads/main", wf + "release.yml@refs/heads/main", true},
		{"a branch whose name ends in the pinned ref", wf + "*@refs/heads/main", wf + "release.yml@refs/heads/evil@refs/heads/main", false},
		{"a case variant of the ref", wf + "*@refs/heads/main", wf + "release.yml@refs/heads/MAIN", false},
		{"another branch", wf + "*@refs/heads/dev", wf + "release.yml@refs/heads/main", false},
		{"owner and repo stay case-insensitive", wf + "*@refs/heads/main", "https://github.com/ORG/Repo/.github/workflows/release.yml@refs/heads/main", true},
		{"a wildcard in the ref keeps its case", wf + "release.yml@refs/tags/v*", wf + "release.yml@refs/tags/v1.2.3", true},
		{"a wildcard in the ref does not cross '@'", wf + "release.yml@refs/tags/v*", wf + "release.yml@refs/tags/v1@refs/heads/x", false},
		{"'**' crosses '@' when the author asks for it", wf + "**@refs/heads/main", wf + "release.yml@refs/heads/evil@refs/heads/main", true},
		{"a pattern without '@' is unchanged", "https://github.com/org/repo/*", wf + "release.yml@refs/heads/anything", true},
		{"a pattern without '@' still folds case", "https://github.com/org/repo/*", "https://github.com/ORG/repo/x@refs/heads/MAIN", true},
		{"a pattern without '@' folds the value's ref too", "https://github.com/org/repo/*main", "https://github.com/org/repo/x@refs/heads/MAIN", true},
		{"a ref that contains '@' keeps its case", wf + "*@refs/heads/Release@v1", wf + "x.yml@refs/heads/release@v1", false},
		{"a ref that contains '@' matches as written", wf + "*@refs/heads/Release@v1", wf + "x.yml@refs/heads/Release@v1", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkSANConstraint("uri", []string{c.pattern}, []string{c.value}, false)
			if c.ok && err != nil {
				t.Fatalf("%q should accept %q: %v", c.pattern, c.value, err)
			}
			if !c.ok && err == nil {
				t.Fatalf("%q must refuse %q", c.pattern, c.value)
			}
		})
	}
}
