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

package agenthook

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// codexRepo is a repository root with a .git directory, symlinks resolved.
func codexRepo(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	return root
}

// The Codex install writes .codex/hooks.json, never Claude Code's settings,
// with Codex's SessionEnd budget: Codex allows at most 3 seconds there.
func TestCodexInstallWritesTheProjectHooksFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CODEX_HOME", "")
	root := codexRepo(t)
	path, changed, err := Install(root, AdapterCodex)
	if err != nil || !changed || path != filepath.Join(root, ".codex", "hooks.json") {
		t.Fatalf("install: %q %v %v", path, changed, err)
	}
	if _, err := os.Stat(SettingsPath(root)); !os.IsNotExist(err) {
		t.Error("the Codex install wrote Claude Code's settings")
	}
	b, err := os.ReadFile(path) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		cmd     string
		timeout string
	}{
		"SessionStart": {"cilock session start --hook --adapter codex", "60"},
		"SessionEnd":   {"cilock session end --hook --adapter codex", "3"},
	}
	for ev, w := range want {
		es := entries(t, b, ev)
		if len(es) != 1 {
			t.Fatalf("%s: %d entries, want 1", ev, len(es))
		}
		e := es[0]
		if e["command"] != w.cmd || e["type"] != "command" || e["async"] != nil {
			t.Errorf("%s entry = %v", ev, e)
		}
		if n, _ := e["timeout"].(float64); fmt.Sprint(n) != w.timeout {
			t.Errorf("%s timeout = %v, want %s", ev, e["timeout"], w.timeout)
		}
	}
	if _, changed, err := Install(root, AdapterCodex); err != nil || changed {
		t.Errorf("second install: changed=%v err=%v", changed, err)
	}
	if _, changed, err := Uninstall(root, AdapterCodex); err != nil || !changed {
		t.Fatalf("uninstall: %v %v", changed, err)
	}
	b, err = os.ReadFile(path) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if doc := decode(t, b); len(doc) != 0 {
		t.Errorf("uninstall left %v", doc)
	}
}

// A Codex hooks file holding the user's own hooks (judge's `jade hook` under
// a SessionStart matcher) keeps them through install and uninstall.
func TestCodexInstallKeepsTheUsersHooks(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CODEX_HOME", "")
	root := codexRepo(t)
	mine := `{"hooks":{"SessionStart":[{"matcher":"startup|resume|clear|compact","hooks":[{"type":"command","command":"jade hook","timeout":8,"statusMessage":"Loading Judge context"}]}],"PreToolUse":[{"matcher":"^Bash$","hooks":[{"type":"command","command":"jade hook","timeout":30}]}]}}`
	if err := os.MkdirAll(filepath.Join(root, ".codex"), 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, ".codex", "hooks.json")
	if err := os.WriteFile(path, []byte(mine), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Install(root, AdapterCodex); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Uninstall(root, AdapterCodex); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(mine), &want); err != nil {
		t.Fatal(err)
	}
	gb, _ := json.Marshal(got)
	wb, _ := json.Marshal(want)
	if string(gb) != string(wb) {
		t.Errorf("round trip changed the user's hooks:\n got %s\nwant %s", gb, wb)
	}
}

// A repository whose .codex is the user's Codex home ($CODEX_HOME, or
// ~/.codex through a dotfiles link) is refused: its hooks.json is the user's
// own and would apply to every project.
func TestCodexInstallRefusesTheUsersCodexHome(t *testing.T) {
	t.Run("CODEX_HOME", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		root := codexRepo(t)
		if err := os.Mkdir(filepath.Join(root, ".codex"), 0o750); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CODEX_HOME", filepath.Join(root, ".codex"))
		if _, _, err := Install(root, AdapterCodex); err == nil {
			t.Error("installed into $CODEX_HOME")
		}
		if _, _, err := Uninstall(root, AdapterCodex); err == nil {
			t.Error("uninstalled from $CODEX_HOME")
		}
	})
	t.Run("home link", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("CODEX_HOME", "")
		root := codexRepo(t)
		if err := os.Mkdir(filepath.Join(root, ".codex"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, ".codex"), filepath.Join(home, ".codex")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Install(root, AdapterCodex); err == nil {
			t.Error("installed into ~/.codex through a link")
		}
		if _, err := os.Stat(filepath.Join(root, ".codex", "hooks.json")); !os.IsNotExist(err) {
			t.Error("wrote the user's Codex hooks file")
		}
	})
}

// An adapter with no hook file is refused, and writes nothing.
func TestInstallRefusesAnAdapterWithNoHookFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := codexRepo(t)
	if _, _, err := Install(root, "opencode"); err == nil {
		t.Error("installed for an adapter with no hook file")
	}
	if _, err := HookPath(root, "opencode"); err == nil {
		t.Error("HookPath named a file for an adapter with no hook file")
	}
}

// A Codex hook running the legacy `cilock agent event` command is the user's:
// the old installer never wrote Codex, so install and uninstall keep it.
func TestCodexKeepsAUsersLegacyShapedHook(t *testing.T) {
	legacy := []byte(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"cilock agent event --adapter codex","async":true,"timeout":60}]}]}}`)
	out, _, err := Merge(legacy, AdapterCodex)
	if err != nil {
		t.Fatal(err)
	}
	if got := commands(t, out, "Stop"); len(got) != 1 {
		t.Errorf("install removed the user's Stop hook: %v", got)
	}
	out, _, err = Remove(out, AdapterCodex)
	if err != nil {
		t.Fatal(err)
	}
	if got := commands(t, out, "Stop"); len(got) != 1 {
		t.Errorf("uninstall removed the user's Stop hook: %v", got)
	}
}
