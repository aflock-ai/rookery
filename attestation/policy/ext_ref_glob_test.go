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
	"testing"

	"github.com/sigstore/fulcio/pkg/certificate"
)

// TestExtensionGlobRefPin: an extension glob that names a ref pins that ref,
// as a URI SAN glob does (TestURIGlobRefPin). Before, '*' crossed '@', so
// acme/evil running x.yml on a branch named
// "p/.github/workflows/release.yml@refs/heads/main" got a Fulcio certificate
// whose BuildSignerURI satisfied a pin on acme/*'s release.yml at main.
func TestExtensionGlobRefPin(t *testing.T) {
	const pin = "https://github.com/acme/*/.github/workflows/release.yml@refs/heads/main"
	const evil = "https://github.com/acme/evil/.github/workflows/x.yml@refs/heads/p/.github/workflows/release.yml@refs/heads/main"
	cases := []struct {
		name    string
		pattern string
		value   string
		ok      bool
	}{
		{"the pinned workflow and ref", pin, "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main", true},
		{"a branch named like the pinned workflow and ref", pin, evil, false},
		{"another branch", pin, "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/dev", false},
		{"'**' crosses '@' when the author asks for it", "https://github.com/acme/**@refs/heads/main", evil, true},
		{"the ref stays case-sensitive", pin, "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/MAIN", false},
		{"a pattern without '@' is unchanged", "https://github.com/acme/*", evil, true},
	}
	set := map[string]func(*certificate.Extensions, string){
		"BuildSignerURI": func(e *certificate.Extensions, v string) { e.BuildSignerURI = v },
		"BuildConfigURI": func(e *certificate.Extensions, v string) { e.BuildConfigURI = v },
	}
	for field, setField := range set {
		for _, c := range cases {
			t.Run(field+"/"+c.name, func(t *testing.T) {
				var want, got certificate.Extensions
				setField(&want, c.pattern)
				got.Issuer = "https://token.actions.githubusercontent.com"
				setField(&got, c.value)
				rendered, err := got.Render()
				if err != nil {
					t.Fatal(err)
				}
				err = CertConstraint{Extensions: want}.checkExtensions(rendered)
				if c.ok && err != nil {
					t.Fatalf("%q should accept %q: %v", c.pattern, c.value, err)
				}
				if !c.ok && err == nil {
					t.Fatalf("%q must refuse %q", c.pattern, c.value)
				}
			})
		}
	}
}
