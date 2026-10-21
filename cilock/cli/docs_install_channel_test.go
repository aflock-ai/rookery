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
	"os"
	"strings"
	"testing"
)

// cilock releases are published on cilock.dev and the aflock-ai Homebrew tap,
// not as GitHub releases on aflock-ai/rookery (#14620). A visitor to the
// GitHub repository reads these two READMEs first, so each must name that
// channel ahead of the source build: the install script, the brew formula and
// the installation docs.
func TestReadmesNameTheReleaseChannel(t *testing.T) {
	const (
		script = "curl -fsSL https://cilock.dev/install.sh | sh"
		brew   = "brew install aflock-ai/tap/cilock"
		docs   = "https://www.testifysec.com/docs/cilock/getting-started/installation/"
		source = "go install github.com/aflock-ai/rookery/cilock/cmd/cilock@latest"
	)
	for _, path := range []string{"../../README.md", "../README.md"} {
		b, err := os.ReadFile(path) //nolint:gosec // the repository's own READMEs
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := string(b)
		for _, want := range []string{script, brew, docs, "cilock.dev"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s does not contain %q", path, want)
			}
		}
		// The release channel comes first. A source build is the fallback.
		if s, g := strings.Index(text, script), strings.Index(text, source); s >= 0 && g >= 0 && g < s {
			t.Errorf("%s shows `go install` before the cilock.dev install script", path)
		}
	}
}
