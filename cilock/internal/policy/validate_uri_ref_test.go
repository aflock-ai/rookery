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
	"context"
	"slices"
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
			if c.warn && (!strings.Contains(got, `"`+wf+`release.yml@refs/heads/main"`) || !strings.Contains(got, `"`+wf+`release.yml@*"`)) {
				t.Fatalf("the warning must name an explicit ref and release.yml@*: %v", r.Warnings)
			}
			if !r.Valid || len(r.Errors) != 0 {
				t.Fatalf("a warning must not invalidate the policy: %v", r.Errors)
			}
		})
	}
}

// TestExternalFunctionaryWarnsOnURIGlobMissingRef: an external attestation's
// root functionary gets the same warning as a step's, naming the external.
func TestExternalFunctionaryWarnsOnURIGlobMissingRef(t *testing.T) {
	const uri = "https://github.com/org/repo/.github/workflows/gate.yaml*"
	doc := `{"expires":"2099-01-01T00:00:00Z","externalAttestations":{"release-gate":{"name":"release-gate",` +
		`"predicateType":"https://slsa.dev/verification_summary/v1","functionaries":[{"type":"root","certConstraint":` +
		`{"commonname":"*","dnsnames":["*"],"emails":["*"],"organizations":["*"],"roots":["*"],"uris":["` + uri + `"]}}]}}}`
	r := ValidateRawPolicy(context.Background(), []byte(doc))
	want := `External attestation "release-gate", functionary 0: certConstraint.uris entry "` + uri + `" has no '@', ` +
		`so its trailing '*' matches any ref and any workflow file whose name starts with the same text; ` +
		`pin the ref that should sign, for example "https://github.com/org/repo/.github/workflows/gate.yaml@refs/heads/main", ` +
		`or write "https://github.com/org/repo/.github/workflows/gate.yaml@*" to allow any ref that contains no '@' ` +
		`(not "@**": it also matches a different workflow file whose name contains '@'); a glob matches the part before '@' ignoring case, so "@*" also admits a workflow file whose name differs only in case; the exact ref does not`
	if !slices.Contains(r.Warnings, want) {
		t.Fatalf("want warning %q, got %v", want, r.Warnings)
	}
}
