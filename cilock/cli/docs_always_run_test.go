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
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
)

// material, product and command-run run on every `cilock run` that wraps a
// command. Naming them in -a/--attestations is accepted and changes nothing
// (cilock 4.6.2 and main), so an example that lists them teaches a reader that
// they are opt-in (#12072, docs audit F06). This reads every `cilock run` in
// the docs' shell blocks, as TestDocsDirectCLIAttestorListsParse does, and
// fails on one that names an always-run attestor.
func TestDocsDoNotSelectAlwaysRunAttestors(t *testing.T) {
	always := map[string]bool{commandrun.Name: true}
	for _, n := range defaultAttestorNames {
		always[n] = true
	}
	root := filepath.FromSlash("../../site/docs")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(path, ".md") || strings.HasSuffix(path, ".mdx")) {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // the test reads its own docs tree
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, m := range docShellFence.FindAllStringSubmatch(string(raw), -1) {
			for _, value := range docAttestorValues(m[1]) {
				for _, name := range strings.Split(value, ",") {
					if always[strings.TrimSpace(name)] {
						t.Errorf("%s: `cilock run` selects %q, which always runs; drop it from %q", rel, name, value)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
