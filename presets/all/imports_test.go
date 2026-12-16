// jade:ring local
// Copyright 2026 The Aflock Authors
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

package all

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/presets/all/internal/notcarried"
)

const attestorImportPrefix = "github.com/aflock-ai/rookery/plugins/attestors/"

// attestorImportDrift compares the attestor modules on disk under pluginsRoot
// (every directory holding a go.mod) with the attestor blank imports in
// importsFile. missing: on disk, not exempt, not imported. extra: imported but no
// such module. staleExempt: exempted but no such module, so the entry is dead.
func attestorImportDrift(t *testing.T, pluginsRoot, importsFile string, exempt map[string]string) (missing, extra, staleExempt []string) {
	t.Helper()
	entries, err := os.ReadDir(pluginsRoot)
	if err != nil {
		t.Fatalf("read %s: %v", pluginsRoot, err)
	}
	onDisk := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(pluginsRoot, e.Name(), "go.mod")); err == nil {
			onDisk[e.Name()] = true
		}
	}
	file, err := parser.ParseFile(token.NewFileSet(), importsFile, nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse %s: %v", importsFile, err)
	}
	imported := map[string]bool{}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatalf("unquote import %s: %v", spec.Path.Value, err)
		}
		if name, ok := strings.CutPrefix(path, attestorImportPrefix); ok {
			imported[name] = true
		}
	}
	for name := range onDisk {
		if !imported[name] && exempt[name] == "" {
			missing = append(missing, name)
		}
	}
	for name := range imported {
		if !onDisk[name] {
			extra = append(extra, name)
		}
	}
	for name := range exempt {
		if !onDisk[name] {
			staleExempt = append(staleExempt, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	sort.Strings(staleExempt)
	return missing, extra, staleExempt
}

// TestPresetImportsEveryAttestorModule is the derivation: the plugins/attestors
// tree is the list of attestors, and imports.go must equal it, so a new plugin
// cannot ship unreachable from `cilock-all -a <name>`.
func TestPresetImportsEveryAttestorModule(t *testing.T) {
	missing, extra, stale := attestorImportDrift(t, filepath.Join("..", "..", "plugins", "attestors"), "imports.go", notcarried.Attestors)
	if len(missing) > 0 {
		t.Errorf("plugins/attestors modules not imported by presets/all/imports.go (add the blank import plus the go.mod replace and require, or exempt it in internal/notcarried with a reason): %v", missing)
	}
	if len(extra) > 0 {
		t.Errorf("presets/all/imports.go imports attestors with no module under plugins/attestors: %v", extra)
	}
	if len(stale) > 0 {
		t.Errorf("notcarried.Attestors lists modules that no longer exist: %v", stale)
	}
}

func TestAttestorImportDriftReportsNewPlugin(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"alpha", "beta", "newly-added"} {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	imports := filepath.Join(t.TempDir(), "imports.go")
	src := "package all\n\nimport (\n\t_ \"" + attestorImportPrefix + "alpha\"\n\t_ \"" + attestorImportPrefix + "beta\"\n\t_ \"" + attestorImportPrefix + "removed\"\n)\n"
	if err := os.WriteFile(imports, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	missing, extra, stale := attestorImportDrift(t, root, imports, map[string]string{"gone": "x"})
	if strings.Join(missing, ",") != "newly-added" {
		t.Errorf("missing = %v, want [newly-added]", missing)
	}
	if strings.Join(extra, ",") != "removed" {
		t.Errorf("extra = %v, want [removed]", extra)
	}
	if strings.Join(stale, ",") != "gone" {
		t.Errorf("staleExempt = %v, want [gone]", stale)
	}
	missing, _, _ = attestorImportDrift(t, root, imports, map[string]string{"newly-added": "reason"})
	if len(missing) != 0 {
		t.Errorf("an exempted module was still reported missing: %v", missing)
	}
}
