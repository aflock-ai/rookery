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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, b)
	}
	return m
}

func commands(t *testing.T, b []byte, ev string) []string {
	t.Helper()
	hooks, _ := decode(t, b)["hooks"].(map[string]any)
	groups, _ := hooks[ev].([]any)
	var out []string
	for _, g := range groups {
		entries, _ := g.(map[string]any)["hooks"].([]any)
		for _, e := range entries {
			out = append(out, e.(map[string]any)["command"].(string))
		}
	}
	return out
}

func TestMergeIntoEmptyAddsStartAndEnd(t *testing.T) {
	out, changed, err := Merge(nil, "claude-code")
	if err != nil || !changed {
		t.Fatalf("merge: %v changed=%v", err, changed)
	}
	want := map[string]string{
		"SessionStart": "cilock session start --hook --adapter claude-code",
		"SessionEnd":   "cilock session end --hook --adapter claude-code",
	}
	for ev, cmd := range want {
		if got := commands(t, out, ev); len(got) != 1 || got[0] != cmd || Command("claude-code", ev) != cmd {
			t.Errorf("%s: %v", ev, got)
		}
	}
	if hooks := decode(t, out)["hooks"].(map[string]any); len(hooks) != len(want) {
		t.Errorf("hooks on events other than start and end: %v", hooks)
	}
}

// entries decodes the entries under event.
func entries(t *testing.T, settings []byte, event string) []map[string]any {
	t.Helper()
	var doc struct {
		Hooks map[string][]struct {
			Hooks []map[string]any `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(settings, &doc); err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, g := range doc.Hooks[event] {
		out = append(out, g.Hooks...)
	}
	return out
}

func TestStartAndEndRunSynchronously(t *testing.T) {
	out, _, err := Merge(nil, "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []string{"SessionStart", "SessionEnd"} {
		got := entries(t, out, ev)
		if len(got) != 1 {
			t.Fatalf("%s: %v", ev, got)
		}
		if _, async := got[0]["async"]; async {
			t.Errorf("%s runs async", ev)
		}
	}
}

// legacyInstall is what installs wrote for `cilock agent event`: start and end
// synchronous, the other three async, beside a user's own Stop hook.
func legacyInstall() []byte {
	sync := `{"type":"command","command":"cilock agent event --adapter claude-code","timeout":60}`
	async := `{"type":"command","command":"cilock agent event --adapter claude-code","async":true,"timeout":60}`
	return []byte(`{"hooks":{"SessionStart":[{"hooks":[` + sync + `]}],"SessionEnd":[{"hooks":[` + sync + `]}],` +
		`"UserPromptSubmit":[{"hooks":[` + async + `]}],"Notification":[{"hooks":[` + async + `]}],` +
		`"Stop":[{"hooks":[` + async + `]},{"hooks":[{"type":"command","command":"./mine.sh"}]}]}}`)
}

// TestTheAgentEventInstallIsReplacedAndRemoved: an install never keeps calling
// the removed `cilock agent event`, and a user's hook beside it stays.
func TestTheAgentEventInstallIsReplacedAndRemoved(t *testing.T) {
	up, changed, err := Merge(legacyInstall(), "claude-code")
	if err != nil || !changed {
		t.Fatalf("merge: %v %v", err, changed)
	}
	if strings.Contains(string(up), "agent event") {
		t.Fatalf("the agent event hooks survived the install:\n%s", up)
	}
	for _, ev := range []string{"SessionStart", "SessionEnd"} {
		if got := commands(t, up, ev); len(got) != 1 || got[0] != Command("claude-code", ev) {
			t.Errorf("%s: %v", ev, got)
		}
	}
	if got := commands(t, up, "Stop"); len(got) != 1 || got[0] != "./mine.sh" {
		t.Errorf("Stop: %v", got)
	}
	hooks := decode(t, up)["hooks"].(map[string]any)
	for _, ev := range []string{"UserPromptSubmit", "Notification"} {
		if _, ok := hooks[ev]; ok {
			t.Errorf("%s left behind empty", ev)
		}
	}
	if _, again, err := Merge(up, "claude-code"); err != nil || again {
		t.Errorf("a second merge changed the settings: %v %v", again, err)
	}
	gone, changed, err := Remove(legacyInstall(), "claude-code")
	if err != nil || !changed || strings.Contains(string(gone), "agent event") {
		t.Fatalf("remove left the agent event hooks: %v %v\n%s", err, changed, gone)
	}
	if got := commands(t, gone, "Stop"); len(got) != 1 || got[0] != "./mine.sh" {
		t.Errorf("remove touched the user's hook: %v", got)
	}
}

func TestMergeKeepsEverythingElseAndIsIdempotent(t *testing.T) {
	in := []byte(`{"permissions":{"allow":["Bash(ls)"]},"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"./mine.sh"}]}],"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"guard"}]}]}}`)
	once, changed, err := Merge(in, "claude-code")
	if err != nil || !changed {
		t.Fatalf("merge: %v %v", err, changed)
	}
	if got := commands(t, once, "SessionStart"); len(got) != 2 || got[0] != "./mine.sh" {
		t.Errorf("SessionStart lost or reordered the existing hook: %v", got)
	}
	if got := commands(t, once, "PreToolUse"); len(got) != 1 || got[0] != "guard" {
		t.Errorf("an unrelated event changed: %v", got)
	}
	if _, ok := decode(t, once)["permissions"]; !ok {
		t.Error("an unrelated key was dropped")
	}
	twice, changed, err := Merge(once, "claude-code")
	if err != nil || changed || string(twice) != string(once) {
		t.Errorf("second merge changed the file: %v %v", err, changed)
	}
}

func TestRemoveUndoesMergeAndOnlyThat(t *testing.T) {
	in := []byte(`{"model":"x","hooks":{"Stop":[{"hooks":[{"type":"command","command":"./mine.sh"}]}]}}`)
	merged, _, err := Merge(in, "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	removed, changed, err := Remove(merged, "claude-code")
	if err != nil || !changed {
		t.Fatalf("remove: %v %v", err, changed)
	}
	if strings.Contains(string(removed), "cilock session") {
		t.Errorf("remove left a cilock hook:\n%s", removed)
	}
	if got := commands(t, removed, "Stop"); len(got) != 1 || got[0] != "./mine.sh" {
		t.Errorf("remove touched the user's hook: %v", got)
	}
	hooks := decode(t, removed)["hooks"].(map[string]any)
	if _, ok := hooks["SessionStart"]; ok {
		t.Error("an event left empty was kept")
	}
	again, changed, err := Remove(removed, "claude-code")
	if err != nil || changed || string(again) != string(removed) {
		t.Errorf("second remove changed the file: %v %v", err, changed)
	}
	empty, _, _ := Remove(mustMerge(t, nil), "claude-code")
	if _, ok := decode(t, empty)["hooks"]; ok {
		t.Error("an empty hooks object was left behind")
	}
}

func mustMerge(t *testing.T, b []byte) []byte {
	t.Helper()
	out, _, err := Merge(b, "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRefusesShapesItWouldClobber(t *testing.T) {
	for name, in := range map[string]string{
		"not json":           `{nope`,
		"null":               `null`,
		"two values":         `{} {}`,
		"hooks not object":   `{"hooks":[]}`,
		"event not list":     `{"hooks":{"Stop":{}}}`,
		"group not object":   `{"hooks":{"Stop":["x"]}}`,
		"group hooks not []": `{"hooks":{"Stop":[{"hooks":"x"}]}}`,
	} {
		if _, _, err := Merge([]byte(in), "claude-code"); err == nil {
			t.Errorf("%s: merged", name)
		}
		if _, _, err := Remove([]byte(in), "claude-code"); err == nil {
			t.Errorf("%s: removed", name)
		}
	}
}

func TestInstallUninstallOnDisk(t *testing.T) {
	// Install answers the resolved path; on macOS t.TempDir() is under /var, a symlink to /private/var.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	path, changed, err := Install(sub, "claude-code")
	if err != nil || !changed || path != SettingsPath(root) {
		t.Fatalf("install: %q %v %v", path, changed, err)
	}
	if _, changed, _ := Install(sub, "claude-code"); changed {
		t.Error("second install changed the file")
	}
	if _, changed, err := Uninstall(root, "claude-code"); err != nil || !changed {
		t.Fatalf("uninstall: %v %v", changed, err)
	}
}

func TestInstallRefusesSymlinksAndNonRepos(t *testing.T) {
	if _, _, err := Install(t.TempDir(), "claude-code"); err == nil {
		t.Error("installed outside a repository")
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, ".claude")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, _, err := Install(root, "claude-code"); err == nil {
		t.Error("wrote through a symlinked .claude directory")
	}
}

func TestInstallKeepsTheSettingsFileMode(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	path := SettingsPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"env":{"TOKEN":"x"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Install(root, "claude-code"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode after install = %v, %v; want 0600 kept", fi.Mode().Perm(), err)
	}
}

func TestInstallRefusesARepositoryRootedAtHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Mkdir(filepath.Join(home, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(home, "proj")
	if err := os.Mkdir(project, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Install(project, "claude-code"); err == nil {
		t.Error("installed into the home directory's settings")
	}
	if _, _, err := Uninstall(project, "claude-code"); err == nil {
		t.Error("uninstalled from the home directory's settings")
	}
}

func TestAUsersMatcherScopedCopyIsNotTheManagedHook(t *testing.T) {
	user := `{"matcher":"startup","hooks":[{"type":"command","command":"` + Command("claude-code", "SessionStart") + `","timeout":60}]}`
	in := []byte(`{"hooks":{"SessionStart":[` + user + `]}}`)
	merged, changed, err := Merge(in, "claude-code")
	if err != nil || !changed {
		t.Fatalf("merge: %v %v", err, changed)
	}
	groups := decode(t, merged)["hooks"].(map[string]any)["SessionStart"].([]any)
	if len(groups) != 2 {
		t.Fatalf("install skipped the unconditional SessionStart hook: %v", groups)
	}
	removed, _, err := Remove(merged, "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	left := decode(t, removed)["hooks"].(map[string]any)["SessionStart"].([]any)
	if len(left) != 1 || left[0].(map[string]any)["matcher"] != "startup" {
		t.Errorf("uninstall touched the user's matcher-scoped hook: %v", left)
	}
	again, changed, err := Remove(in, "claude-code")
	if err != nil || changed || string(again) != string(in) {
		t.Errorf("uninstall without an install changed the user's hook: %v %v", err, changed)
	}
}

func TestAUsersOwnCopyOfTheCommandIsNotTheManagedHook(t *testing.T) {
	user := `{"hooks":[{"type":"command","command":"` + Command("claude-code", "SessionEnd") + `","timeout":5}]}`
	in := []byte(`{"hooks":{"SessionEnd":[` + user + `]}}`)
	merged, changed, err := Merge(in, "claude-code")
	if err != nil || !changed {
		t.Fatalf("merge: %v %v", err, changed)
	}
	if groups := decode(t, merged)["hooks"].(map[string]any)["SessionEnd"].([]any); len(groups) != 2 {
		t.Fatalf("install skipped the SessionEnd hook: %v", groups)
	}
	removed, _, err := Remove(merged, "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	left := decode(t, removed)["hooks"].(map[string]any)["SessionEnd"].([]any)
	entries := left[0].(map[string]any)["hooks"].([]any)
	if len(left) != 1 || entries[0].(map[string]any)["timeout"] != float64(5) {
		t.Errorf("uninstall touched the user's own hook: %v", left)
	}
	if again, changed, err := Remove(in, "claude-code"); err != nil || changed || string(again) != string(in) {
		t.Errorf("uninstall without an install changed the user's hook: %v %v", err, changed)
	}
}

func TestInstallRefusesARepositoryThatHoldsTheGlobalSettings(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dotfiles := t.TempDir()
	for _, d := range []string{".git", ".claude"} {
		if err := os.Mkdir(filepath.Join(dotfiles, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dotfiles, ".claude"), filepath.Join(home, ".claude")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, _, err := Install(dotfiles, "claude-code"); err == nil {
		t.Error("installed into the settings ~/.claude points at")
	}
	if _, err := os.Stat(SettingsPath(dotfiles)); !os.IsNotExist(err) {
		t.Errorf("a refused install wrote the file: %v", err)
	}
	if err := os.WriteFile(SettingsPath(dotfiles), mustMerge(t, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Uninstall(dotfiles, "claude-code"); err == nil {
		t.Error("uninstalled from the settings ~/.claude points at")
	}
}

func TestInstallRefusesTheClaudeConfigDir(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	repo := t.TempDir()
	for _, d := range []string{".git", ".claude"} {
		if err := os.Mkdir(filepath.Join(repo, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(repo, ".claude"))
	if _, _, err := Install(repo, "claude-code"); err == nil {
		t.Error("installed into $CLAUDE_CONFIG_DIR")
	}
	if _, _, err := Uninstall(repo, "claude-code"); err == nil {
		t.Error("uninstalled from $CLAUDE_CONFIG_DIR")
	}
}

func TestMergeKeepsNumbersExactly(t *testing.T) {
	in := []byte(`{"big":9007199254740993,"frac":1.50}`)
	out := string(mustMerge(t, in))
	for _, want := range []string{`"big": 9007199254740993`, `"frac": 1.50`} {
		if !strings.Contains(out, want) {
			t.Errorf("merge rewrote a number; want %s in\n%s", want, out)
		}
	}
	removed, _, err := Remove([]byte(out), "claude-code")
	if err != nil || !strings.Contains(string(removed), `"big": 9007199254740993`) {
		t.Errorf("remove rewrote a number: %v\n%s", err, removed)
	}
}

func TestInstallRefusesAClaudeConfigDirThatDoesNotExistYet(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(repo, ".claude"))
	if _, _, err := Install(repo, "claude-code"); err == nil {
		t.Error("installed into a $CLAUDE_CONFIG_DIR that did not exist yet")
	}
	if _, err := os.Stat(filepath.Join(repo, ".claude")); !os.IsNotExist(err) {
		t.Errorf("a refused install created the directory: %v", err)
	}
}

func TestRemoveKeepsAnUnrelatedEmptyEvent(t *testing.T) {
	own := `{"type":"command","command":"cilock agent event --adapter claude-code","async":true,"timeout":60}`
	in := []byte(`{"hooks":{"Notification":[],"Stop":[{"hooks":[` + own + `]}]}}`)
	out, changed, err := Remove(in, "claude-code")
	if err != nil || !changed {
		t.Fatalf("remove: %v %v", err, changed)
	}
	if _, ok := decode(t, out)["hooks"].(map[string]any)["Notification"]; !ok {
		t.Errorf("remove dropped the user's empty Notification list:\n%s", out)
	}
}

func TestInstallRefusesADanglingGlobalSettingsLink(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dotfiles := t.TempDir()
	for _, d := range []string{".git", ".claude"} {
		if err := os.Mkdir(filepath.Join(dotfiles, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(home, ".claude"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(SettingsPath(dotfiles), SettingsPath(home)); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, _, err := Install(dotfiles, "claude-code"); err == nil {
		t.Error("installed through a dangling ~/.claude/settings.json link")
	}
	if _, err := os.Lstat(SettingsPath(dotfiles)); !os.IsNotExist(err) {
		t.Errorf("a refused install created the link's target: %v", err)
	}
}

func TestInstallFollowsASymlinkedWorkingDir(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, r := range []string{a, b} {
		if err := os.Mkdir(filepath.Join(r, ".git"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(b, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(a, "link")
	if err := os.Symlink(filepath.Join(b, "sub"), link); err != nil {
		t.Skip("symlinks unavailable")
	}
	path, _, err := Install(link, "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(SettingsPath(a)); !os.IsNotExist(err) {
		t.Errorf("installed into the link's parent repository %s", a)
	}
	if want, _ := filepath.EvalSymlinks(b); filepath.Dir(filepath.Dir(path)) != want {
		t.Errorf("installed at %s, want under %s", path, want)
	}
}

// TestUninstallKeepsAUsersAsyncSessionHook: Merge writes the session commands
// synchronously only, so an async entry for one is the user's own and
// uninstall keeps it, while the legacy async agent event entry beside it goes.
func TestUninstallKeepsAUsersAsyncSessionHook(t *testing.T) {
	mine := `{"type":"command","command":"cilock session start --hook --adapter claude-code","async":true,"timeout":60}`
	legacy := `{"type":"command","command":"cilock agent event --adapter claude-code","async":true,"timeout":60}`
	in := []byte(`{"hooks":{"SessionStart":[{"hooks":[` + mine + `,` + legacy + `]}]}}`)
	out, changed, err := Remove(in, "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("the legacy entry was not removed")
	}
	if !strings.Contains(string(out), "cilock session start") {
		t.Errorf("uninstall removed the user's async session hook:\n%s", out)
	}
	if strings.Contains(string(out), "cilock agent event") {
		t.Errorf("uninstall kept the legacy async entry:\n%s", out)
	}
}
