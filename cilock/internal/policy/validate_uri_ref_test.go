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

import (
	"strings"
	"testing"
)

// TestRootFunctionaryWarnsOnURIGlobMissingRef (#19843): `cilock policy
// validate` warns on a uri glob that ends a workflow file in a bare '*' with
// no '@', suggests the '@*' spelling, and keeps the policy valid.
func TestRootFunctionaryWarnsOnURIGlobMissingRef(t *testing.T) {
	const wf = "https://github.com/org/repo/.github/workflows/"
	cases := []struct {
		name string
		uri  string
		warn bool
	}{
		{"star after the file name", wf + "release.yml*", true},
		{"the @* spelling", wf + "release.yml@*", false},
		{"no trailing star", wf + "release.yml", false},
		{"an @ elsewhere", wf + "release.yml@refs/heads/*", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := ValidationResult{Valid: true}
			validateRootFunctionaryConstraints("release", 0, &certConstraint{CommonName: "*", URIs: []string{c.uri}}, &r)
			got := strings.Join(r.Warnings, "\n")
			saw := strings.Contains(got, "matches any ref")
			if saw != c.warn {
				t.Fatalf("uri %q: warned=%v, want %v: %v", c.uri, saw, c.warn, r.Warnings)
			}
			if c.warn && !strings.Contains(got, `"`+wf+`release.yml@*"`) {
				t.Fatalf("the warning must suggest release.yml@*: %v", r.Warnings)
			}
			if !r.Valid || len(r.Errors) != 0 {
				t.Fatalf("a warning must not invalidate the policy: %v", r.Errors)
			}
		})
	}
}
