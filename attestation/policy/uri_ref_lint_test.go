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

const lintWF = "https://github.com/org/repo/.github/workflows/"

// TestURIGlobMissingRef (#19843): a uri glob that ends a workflow file name in
// a bare '*' with no '@' is flagged, and the lint suggests the '@*' spelling.
func TestURIGlobMissingRef(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		want    string // "" means no finding
	}{
		{"star after the file name warns", lintWF + "release.yml*", lintWF + "release.yml@*"},
		{"double star after the file name warns", lintWF + "release.yml**", lintWF + "release.yml@*"},
		{"yaml extension warns", lintWF + "release.YAML*", lintWF + "release.YAML@*"},
		{"gitlab ci file warns", "https://gitlab.com/org/repo//.gitlab-ci.yml*", "https://gitlab.com/org/repo//.gitlab-ci.yml@*"},
		{"the @* spelling does not warn", lintWF + "release.yml@*", ""},
		{"no trailing star does not warn", lintWF + "release.yml", ""},
		{"a star elsewhere without a trailing star does not warn", lintWF + "*.yml", ""},
		{"an @ elsewhere does not warn", lintWF + "release.yml@refs/heads/*", ""},
		{"an @ before the file does not warn", "https://user@github.com/org/repo/.github/workflows/release.yml*", ""},
		{"a directory glob does not warn", "https://github.com/org/repo/*", ""},
		{"a spiffe glob does not warn", "spiffe://platform.example/tenant/abc/agent/*", ""},
		{"a bare star does not warn", "*", ""},
		{"empty does not warn", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := URIGlobMissingRef(c.pattern)
			if ok != (c.want != "") || got != c.want {
				t.Fatalf("URIGlobMissingRef(%q) = %q, %v; want %q", c.pattern, got, ok, c.want)
			}
		})
	}
}

// TestURIGlobMissingRef_LoadWarning: Policy.Validate warns at load, once per
// process, for a step whose functionary carries such a uri, and still loads it.
func TestURIGlobMissingRef_LoadWarning(t *testing.T) {
	forget := func() {
		globWarnSeen.Range(func(k, _ any) bool {
			if s, ok := k.(string); ok && strings.HasPrefix(s, uriMissingRefWarnKey) {
				globWarnSeen.Delete(k)
			}
			return true
		})
	}
	forget()
	t.Cleanup(forget)

	p := Policy{Steps: map[string]Step{
		"release": {Name: "release", Functionaries: []Functionary{{Type: "root",
			CertConstraint: CertConstraint{URIs: []string{lintWF + "release.yml*"}}}}},
		"build": {Name: "build", Functionaries: []Functionary{{Type: "root",
			CertConstraint: CertConstraint{URIs: []string{lintWF + "build.yml@*"}}}}},
	}}
	capt := installWarnCapture(t)
	if err := p.Validate(); err != nil {
		t.Fatalf("the warned policy must still load: %v", err)
	}
	if !capt.sawContaining(`step "release"`) || !capt.sawContaining(`"`+lintWF+`release.yml@*"`) {
		t.Fatalf("no load warning suggesting release.yml@*: %v", capt.lines)
	}
	if capt.sawContaining(`step "build"`) {
		t.Fatalf("the @* spelling must not warn: %v", capt.lines)
	}

	again := installWarnCapture(t)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if again.sawContaining("release.yml") {
		t.Fatalf("the warning fires once per process: %v", again.lines)
	}
}

// TestURIGlobMissingRef_VerdictUnchanged: the lint observes only. The warned
// pattern keeps matching every ref and every file name it extends, exactly as
// before #19843; the suggested spelling is what narrows it.
func TestURIGlobMissingRef_VerdictUnchanged(t *testing.T) {
	warned := lintWF + "release.yml*"
	suggested, ok := URIGlobMissingRef(warned)
	if !ok {
		t.Fatalf("%q should be flagged", warned)
	}
	cases := []struct {
		value       string
		warnedOK    bool
		suggestedOK bool
	}{
		{lintWF + "release.yml@refs/heads/main", true, true},
		{lintWF + "release.yml@refs/heads/feature/x", true, true},
		{lintWF + "release.yml-other.yml@refs/heads/main", true, false},
		{lintWF + "build.yml@refs/heads/main", false, false},
	}
	for _, c := range cases {
		for _, p := range []struct {
			pattern string
			ok      bool
		}{{warned, c.warnedOK}, {suggested, c.suggestedOK}} {
			err := checkSANConstraint("uri", []string{p.pattern}, []string{c.value}, false)
			if p.ok != (err == nil) {
				t.Errorf("checkSANConstraint(%q, %q) err = %v, want accept=%v", p.pattern, c.value, err, p.ok)
			}
		}
	}
}
