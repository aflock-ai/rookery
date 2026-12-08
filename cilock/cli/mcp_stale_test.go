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

//go:build linux || darwin

// jade:ring local

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// clearStaleEnv unsets every variable that moves a config the scan reads.
func clearStaleEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"CODEX_HOME", "CLAUDE_CONFIG_DIR", "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(k, "")
	}
}

func writeStaleConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Each client config format: the loopback entry is found with the file and its
// removal; an entry elsewhere, the hosted server, and the stdio line are not.
func TestStaleRegistrationPerFormat(t *testing.T) {
	clearStaleEnv(t)
	cwd, home := t.TempDir(), t.TempDir()
	for name, c := range map[string]struct {
		path, body, entry, remove string
	}{
		"project .mcp.json": {filepath.Join(cwd, ".mcp.json"),
			`{"mcpServers":{"cilockd":{"type":"http","url":"http://127.0.0.1:7717/mcp"},"testifysec":{"type":"http","url":"https://platform.testifysec.com/mcp"},"ok":{"command":"cilock","args":["mcp"]}}}`,
			"cilockd", "claude mcp remove --scope project cilockd"},
		"~/.claude.json user scope": {filepath.Join(home, ".claude.json"),
			`{"mcpServers":{"testifysec":{"type":"http","url":"http://localhost:7717/mcp"}}}`,
			"testifysec", "claude mcp remove --scope user testifysec"},
		"~/.claude.json local scope": {filepath.Join(home, ".claude.json"),
			`{"projects":{"` + cwd + `":{"mcpServers":{"cilockd":{"type":"http","url":"https://127.0.0.1:7717/mcp"}}},"/elsewhere":{"mcpServers":{"x":{"url":"http://127.0.0.1:7717/mcp"}}}}}`,
			"cilockd", "claude mcp remove --scope local cilockd"},
		"~/.codex/config.toml": {filepath.Join(home, ".codex", "config.toml"),
			"model = \"x\"\n[mcp_servers.cilockd]\nurl = \"http://127.0.0.1:7717/mcp\"\n[mcp_servers.fine]\ncommand = \"cilock\"\nargs = [\"mcp\"]\n",
			"cilockd", "codex mcp remove cilockd"},
		"~/.gemini/settings.json": {filepath.Join(home, ".gemini", "settings.json"),
			`{"mcpServers":{"cilockd":{"httpUrl":"http://[::1]:7717/mcp"},"other":{"httpUrl":"http://127.0.0.1:8080/mcp"}}}`,
			"cilockd", "delete the \"cilockd\" entry under mcpServers in " + filepath.Join(home, ".gemini", "settings.json")},
		"project .gemini/settings.json": {filepath.Join(cwd, ".gemini", "settings.json"),
			`{"mcpServers":{"cilockd":{"httpUrl":"http://127.0.0.1:7717/mcp"}}}`,
			"cilockd", "delete the \"cilockd\" entry under mcpServers in " + filepath.Join(cwd, ".gemini", "settings.json")},
		"opencode.json": {filepath.Join(cwd, "opencode.json"),
			`{"$schema":"https://opencode.ai/config.json","mcp":{"cilockd":{"type":"remote","url":"http://127.0.0.1:7717/mcp"},"ok":{"type":"local","command":["cilock","mcp"]}}}`,
			"cilockd", "delete the \"cilockd\" entry under mcp in " + filepath.Join(cwd, "opencode.json")},
	} {
		writeStaleConfig(t, c.path, c.body)
		found, unchecked := findStaleRegistrations(cwd, home)
		if len(unchecked) != 0 || len(found) != 1 || found[0].File != c.path || found[0].Name != c.entry || found[0].Remove != c.remove {
			t.Errorf("%s: found %+v unchecked %v, want one entry %q in %s removed by %q", name, found, unchecked, c.entry, c.path, c.remove)
		}
		if err := os.Remove(c.path); err != nil {
			t.Fatal(err)
		}
	}
}

// OpenCode's user config: $OPENCODE_CONFIG_DIR/opencode.json, else
// $XDG_CONFIG_HOME/opencode/opencode.json, else ~/.config/opencode/opencode.json,
// and the file OPENCODE_CONFIG names (opencode dev 383873d1:
// packages/util/src/global-roots.ts:7, packages/util/src/global.ts:79,
// packages/cli/src/server-process.ts:132, packages/core/src/config/discovery.ts:13,160).
func TestStaleRegistrationReadsOpenCodeUserConfig(t *testing.T) {
	clearStaleEnv(t)
	entry := `{"mcp":{"cilockd":{"type":"remote","url":"http://127.0.0.1:7717/mcp"}}}`
	cwd, home := t.TempDir(), t.TempDir()
	def := filepath.Join(home, ".config", "opencode", "opencode.json")
	writeStaleConfig(t, def, entry)
	found, _ := findStaleRegistrations(cwd, home)
	if len(found) != 1 || found[0].File != def || found[0].Remove != "delete the \"cilockd\" entry under mcp in "+def {
		t.Fatalf("~/.config/opencode/opencode.json: %+v", found)
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if found, _ := findStaleRegistrations(cwd, home); len(found) != 0 {
		t.Fatalf("XDG_CONFIG_HOME set: the default path was read: %+v", found)
	}
	writeStaleConfig(t, filepath.Join(xdg, "opencode", "opencode.json"), entry)
	if found, _ := findStaleRegistrations(cwd, home); len(found) != 1 || found[0].File != filepath.Join(xdg, "opencode", "opencode.json") {
		t.Fatalf("XDG_CONFIG_HOME: %+v", found)
	}
	dir := t.TempDir()
	t.Setenv("OPENCODE_CONFIG_DIR", dir)
	writeStaleConfig(t, filepath.Join(dir, "opencode.json"), entry)
	if found, _ := findStaleRegistrations(cwd, home); len(found) != 1 || found[0].File != filepath.Join(dir, "opencode.json") {
		t.Fatalf("OPENCODE_CONFIG_DIR: %+v", found)
	}
	explicit := filepath.Join(t.TempDir(), "custom.json")
	writeStaleConfig(t, explicit, entry)
	t.Setenv("OPENCODE_CONFIG", explicit)
	found, _ = findStaleRegistrations(cwd, home)
	files := map[string]bool{}
	for _, f := range found {
		files[f.File] = true
	}
	if len(found) != 2 || !files[explicit] || !files[filepath.Join(dir, "opencode.json")] {
		t.Fatalf("OPENCODE_CONFIG: %+v", found)
	}
	// opencode.jsonc: read when it is plain JSON, and named unchecked, never
	// clean, when it carries a comment this reader cannot parse.
	clearStaleEnv(t)
	cwd2, home2 := t.TempDir(), t.TempDir()
	jsonc := filepath.Join(home2, ".config", "opencode", "opencode.jsonc")
	writeStaleConfig(t, jsonc, entry)
	if found, _ := findStaleRegistrations(cwd2, home2); len(found) != 1 || found[0].File != jsonc {
		t.Fatalf("opencode.jsonc: %+v", found)
	}
	writeStaleConfig(t, jsonc, "// my config\n"+entry)
	if found, unchecked := findStaleRegistrations(cwd2, home2); len(found) != 0 || len(unchecked) != 1 || unchecked[0] != jsonc {
		t.Fatalf("opencode.jsonc with a comment: found %+v unchecked %v", found, unchecked)
	}
}

// The scan reads the profile the printed removal edits: with CODEX_HOME or
// CLAUDE_CONFIG_DIR set, a stale entry in the default file is not reported (its
// removal would act on the other profile), and one in the active file is.
func TestStaleRegistrationFollowsTheActiveProfile(t *testing.T) {
	clearStaleEnv(t)
	cwd, home, codex, claude := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("CODEX_HOME", codex)
	t.Setenv("CLAUDE_CONFIG_DIR", claude)
	stale := "[mcp_servers.testifysec]\nurl = \"http://127.0.0.1:7717/mcp\"\n"
	hosted := "[mcp_servers.testifysec]\nurl = \"https://platform.testifysec.com/mcp\"\n"
	writeStaleConfig(t, filepath.Join(home, ".codex", "config.toml"), stale)
	writeStaleConfig(t, filepath.Join(codex, "config.toml"), hosted)
	writeStaleConfig(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{"cilockd":{"url":"http://127.0.0.1:7717/mcp"}}}`)
	writeStaleConfig(t, filepath.Join(claude, ".claude.json"), `{"mcpServers":{"testifysec":{"url":"https://platform.testifysec.com/mcp"}}}`)
	if found, unchecked := findStaleRegistrations(cwd, home); len(found) != 0 || len(unchecked) != 0 {
		t.Fatalf("default profiles reported while others are active: %+v %v", found, unchecked)
	}
	writeStaleConfig(t, filepath.Join(codex, "config.toml"), stale)
	writeStaleConfig(t, filepath.Join(claude, ".claude.json"), `{"mcpServers":{"cilockd":{"url":"http://127.0.0.1:7717/mcp"}}}`)
	found, _ := findStaleRegistrations(cwd, home)
	got := map[string]string{}
	for _, f := range found {
		got[f.File] = f.Remove
	}
	if len(found) != 2 || got[filepath.Join(claude, ".claude.json")] != "claude mcp remove --scope user cilockd" || got[filepath.Join(codex, "config.toml")] != "codex mcp remove testifysec" {
		t.Fatalf("active profiles: %+v", found)
	}
}

// A file that cannot be parsed is reported as unchecked, never as clean, and
// the others are still read.
func TestStaleRegistrationUnparseableFileIsNamed(t *testing.T) {
	clearStaleEnv(t)
	cwd, home := t.TempDir(), t.TempDir()
	writeStaleConfig(t, filepath.Join(home, ".codex", "config.toml"), "[mcp_servers\n")
	writeStaleConfig(t, filepath.Join(cwd, ".mcp.json"), `{"mcpServers":{"cilockd":{"url":"http://127.0.0.1:7717/mcp"}}}`)
	found, unchecked := findStaleRegistrations(cwd, home)
	if len(found) != 1 || len(unchecked) != 1 || unchecked[0] != filepath.Join(home, ".codex", "config.toml") {
		t.Fatalf("found %+v unchecked %v", found, unchecked)
	}
	var w strings.Builder
	warnStaleRegistrations(&w, "cilock mcp", cwd, home)
	if !strings.Contains(w.String(), "could not check "+filepath.Join(home, ".codex", "config.toml")) || !strings.Contains(w.String(), "claude mcp remove --scope project cilockd") {
		t.Fatalf("warning %q", w.String())
	}
}

// The doctor row warns on an entry, skips when a file could not be read, and
// passes when there is nothing; the files are never written.
func TestStaleRegistrationDoctorRowAndReadOnly(t *testing.T) {
	clearStaleEnv(t)
	cwd, home := t.TempDir(), t.TempDir()
	if c := staleRegistrationCheck(cwd, home); c.Status != doctorPass {
		t.Fatalf("nothing registered: %+v", c)
	}
	p := filepath.Join(cwd, ".mcp.json")
	body := `{"mcpServers":{"cilockd":{"url":"http://127.0.0.1:7717/mcp"}}}`
	writeStaleConfig(t, p, body)
	before, _ := os.Stat(p)
	c := staleRegistrationCheck(cwd, home)
	if c.Status != doctorWarn || c.Name != checkNameMCPLoopbackEntry || !strings.Contains(c.Detail, p) || !strings.Contains(c.Detail, "claude mcp remove --scope project cilockd") {
		t.Fatalf("stale entry: %+v", c)
	}
	after, _ := os.Stat(p)
	if raw, _ := os.ReadFile(p); string(raw) != body || !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("the check wrote the config")
	}
	writeStaleConfig(t, p, "{not json")
	if c := staleRegistrationCheck(cwd, home); c.Status != doctorSkip || !strings.Contains(c.Detail, "could not check "+p) {
		t.Fatalf("unparseable: %+v", c)
	}
}

// A path that is not a regular file is not read: a FIFO would block a read to
// EOF forever, so it is named unchecked at once. An oversized file is too.
func TestStaleRegistrationReadsOnlyBoundedRegularFiles(t *testing.T) {
	clearStaleEnv(t)
	cwd, home := t.TempDir(), t.TempDir()
	fifo := filepath.Join(cwd, "opencode.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no FIFO here: ", err)
	}
	if err := os.Mkdir(filepath.Join(cwd, ".mcp.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(home, ".claude.json")
	writeStaleConfig(t, big, `{"x":"`+strings.Repeat("a", maxClientConfig)+`"}`)
	done := make(chan []string, 1)
	go func() { _, u := findStaleRegistrations(cwd, home); done <- u }()
	select {
	case u := <-done:
		want := map[string]bool{fifo: true, filepath.Join(cwd, ".mcp.json"): true, big: true}
		if len(u) != len(want) {
			t.Fatalf("unchecked %v, want %v", u, want)
		}
		for _, p := range u {
			if !want[p] {
				t.Fatalf("unchecked %v, want %v", u, want)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the scan blocked on a FIFO")
	}
}

// The URL is never printed: a loopback proxy URL can carry a token in its query.
func TestStaleRegistrationNeverPrintsTheURL(t *testing.T) {
	clearStaleEnv(t)
	cwd, home := t.TempDir(), t.TempDir()
	writeStaleConfig(t, filepath.Join(cwd, ".mcp.json"), `{"mcpServers":{"proxy":{"url":"http://127.0.0.1:7717/mcp?token=s3cr3t-value"}}}`)
	var w strings.Builder
	warnStaleRegistrations(&w, "cilock mcp", cwd, home)
	c := staleRegistrationCheck(cwd, home)
	for _, out := range []string{w.String(), c.Detail, c.Hint} {
		if strings.Contains(out, "s3cr3t") || strings.Contains(out, "token=") {
			t.Fatalf("output carries the URL: %q", out)
		}
	}
	if !strings.Contains(w.String(), `"proxy"`) || !strings.Contains(w.String(), "--listen or CILOCKD_LISTEN") {
		t.Fatalf("warning %q", w.String())
	}
}

func TestIsLoopbackMCPURL(t *testing.T) {
	for u, want := range map[string]bool{
		"http://127.0.0.1:7717/mcp": true, "https://localhost:7717/mcp": true, "http://[::1]:7717": true, "http://LOCALHOST:7717/mcp": true,
		"http://127.0.0.1:7718/mcp": false, "http://example.com:7717/mcp": false, "unix:///run/x": false, "": false, "http://127.0.0.1/mcp": false,
	} {
		if got := isLoopbackMCPURL(u); got != want {
			t.Errorf("%q: %v, want %v", u, got, want)
		}
	}
}
