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

//go:build linux

// jade:ring local

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodestatus"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// The installed template and rule match only the bytes this cilock carries,
// and the template's digest is the published one.
func TestHostFactsJudgeTheInstalledFiles(t *testing.T) {
	root := t.TempDir()
	for p, body := range map[string]string{nodeunit.TemplatePath: nodeunit.Template, nodeinstall.PolkitRulePath: nodeinstall.PolkitRule} {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	facts := hostFacts(nodestatus.Reader{Root: root, RootUID: os.Getuid()})
	want := map[string]string{"template": nodestatus.StateMatches, "polkit": nodestatus.StateMatches, "node_sock": nodestatus.StateAbsent}
	if len(facts) != len(want) {
		t.Fatalf("%d facts, want %d", len(facts), len(want))
	}
	for _, f := range facts {
		if f.State != want[f.ID] {
			t.Errorf("%s is %s (why %q), want %s", f.ID, f.State, f.Why, want[f.ID])
		}
	}
	for _, it := range facts[0].Evidence {
		if it.Key == "published" && it.Value != "yes" {
			t.Errorf("the installed template is not the published one: %s", it.Value)
		}
	}
}
