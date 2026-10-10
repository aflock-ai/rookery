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

// The direct CLI takes its attestor list as repeated flags or one comma-
// separated value (`-a environment -a git`, `--attestations environment,git`).
// A quoted space-separated value is ONE name, and `cilock run` refuses it:
// "attestor not found: environment git github". The GitHub Action and the
// GitLab component split their `attestations` input on spaces themselves,
// which is why the space form looks right when copied from a workflow into a
// shell (#12072, docs audit F06).
//
// This test reads every `cilock run` in a shell block of the docs and parses
// its attestor flags the way the CLI does: the flag repeats, and each value
// splits on commas (cobra StringSlice), so no resulting name may hold a space.
// Whether each name is a real attestor is not checked here: this test binary
// does not link the plugins cmd/cilock does. Workflow YAML (an Action's `attestations:` input) is
// not a shell block and is not read here. A name built from a shell variable
// cannot be resolved statically and is skipped.

var (
	docShellFence  = regexp.MustCompile("(?ms)^```(?:bash|sh|shell|console)[^\\n]*\\n(.*?)^```")
	docShellWord   = regexp.MustCompile(`"[^"]*"|'[^']*'|\S+`)
	docAttestorArg = regexp.MustCompile(`^(?:-a|--attestations)(?:=(.*))?$`)
)

// docAttestorNames returns, for one shell block, each `cilock run` attestor
// value as the CLI would receive it, unquoted.
func docAttestorValues(block string) []string {
	joined := strings.ReplaceAll(block, "\\\n", " ")
	var out []string
	for _, line := range strings.Split(joined, "\n") {
		words := docShellWord.FindAllString(line, -1)
		for i := 0; i+1 < len(words); i++ {
			if words[i] != "cilock" || words[i+1] != "run" {
				continue
			}
			for j := i + 2; j < len(words); j++ {
				if words[j] == "--" {
					break
				}
				m := docAttestorArg.FindStringSubmatch(words[j])
				if m == nil {
					continue
				}
				v := m[1]
				if !strings.HasPrefix(words[j], "--attestations=") {
					if j+1 >= len(words) {
						break
					}
					j++
					v = words[j]
				}
				out = append(out, strings.Trim(v, `"'`))
			}
		}
	}
	return out
}

func TestDocsDirectCLIAttestorListsParse(t *testing.T) {
	// The docs tree only; not the cilock module this package sits in.
	root := filepath.FromSlash("../../site/docs")
	checked := 0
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
					if strings.ContainsAny(name, "$`<") {
						continue // a variable or a placeholder
					}
					checked++
					if strings.ContainsAny(name, " \t") {
						t.Errorf("%s: `cilock run` gets the attestor list %q as ONE name; the CLI takes -a once per attestor or a comma-separated value (spaces are the Action's input form)", rel, value)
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
	// Non-vacuous: the docs show many `cilock run -a` lists.
	if checked < 20 {
		t.Fatalf("only %d attestor names were found in the docs' shell blocks; the scan is broken", checked)
	}
}

func TestDocAttestorValuesReadsTheCLIForms(t *testing.T) {
	got := docAttestorValues("cilock run --step b \\\n  -a environment -a git \\\n  --attestations=sbom,sarif \\\n  --attestations \"environment git github\" -- make -a notmine")
	want := []string{"environment", "git", "sbom,sarif", "environment git github"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", got, want)
	}
}
