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

// Package agenthook installs and removes the `cilock session` hooks in a
// repository's harness hook file: Claude Code's project settings
// (.claude/settings.json) or Codex's project hooks (.codex/hooks.json), which
// share one shape. The hooks start the agent's session log when the harness
// session starts and end it when it ends
// (docs/design/planned/agent-sessions.md section 4).
//
// It is repo-scoped by design: it never touches a user's home settings. It
// adds one command hook per mapped event, leaves every other key and hook
// alone, and is idempotent both ways
// (docs/design/planned/agent-work-provenance.md §6). Its own entry is the
// entry Merge writes, field for field, in a group with no matcher. A user's
// hook running the same command under a matcher, or with its own timeout or
// sync, is the user's, and neither Merge nor Remove counts or touches it.
package agenthook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Events are the Claude Code hook events a hook is installed on.
var Events = []string{eventStart, eventEnd}

// The Claude Code hook events a session starts and ends on.
const (
	eventStart = "SessionStart"
	eventEnd   = "SessionEnd"
)

// legacyEvents carried the `cilock agent event` hooks installs wrote before
// cilock session existed. Merge and Remove take those out, so no install keeps
// calling a command that is gone.
var legacyEvents = []string{eventStart, "UserPromptSubmit", "Notification", "Stop", eventEnd}

func legacyCommand(adapter string) string { return legacyPrefix + adapter }

// legacyPrefix starts every legacy hook command.
const legacyPrefix = "cilock agent event --adapter "

// Timeout is each hook's budget in seconds.
const Timeout = 60

// codexEndTimeout is the budget of Codex's SessionEnd hook: Codex allows a
// SessionEnd hook at most 3 seconds (https://learn.chatgpt.com/docs/hooks,
// "Timeout"). cilock session end reads no transcript, so it fits; an end
// Codex cuts short leaves the session open, which the next start of the same
// harness session reopens as a resume.
const codexEndTimeout = 3

// The harnesses whose hook files agenthook writes.
const (
	AdapterClaudeCode = "claude-code"
	AdapterCodex      = "codex"
)

// target is where an adapter keeps its hooks: file inside dir at the
// repository root, and, for the user, inside homeDir under the home directory
// or the directory env names. A repository's hook file is never the user's.
type target struct{ dir, file, homeDir, env string }

var targets = map[string]target{
	AdapterClaudeCode: {".claude", "settings.json", ".claude", "CLAUDE_CONFIG_DIR"},
	AdapterCodex:      {".codex", "hooks.json", ".codex", "CODEX_HOME"},
}

func targetOf(adapter string) (target, error) {
	t, ok := targets[adapter]
	if !ok {
		return target{}, fmt.Errorf("adapter %q has no hook file agenthook writes", adapter)
	}
	return t, nil
}

// timeoutOf is the budget of adapter's hook on event.
func timeoutOf(adapter, event string) int {
	if adapter == AdapterCodex && event == eventEnd {
		return codexEndTimeout
	}
	return Timeout
}

// Sync are the events whose hook runs synchronously, so the harness orders a
// session's start and end against each other and against a resume
// (sessions-by-observation.md 1.1, hook order). Every other hook runs async,
// so the agent never waits on it.
var Sync = []string{eventStart, eventEnd}

func isSync(event string) bool {
	for _, e := range Sync {
		if e == event {
			return true
		}
	}
	return false
}

// Command is the hook command for an adapter on event: cilock session start
// on SessionStart, cilock session end on SessionEnd.
func Command(adapter, event string) string {
	verb := "start"
	if event == eventEnd {
		verb = "end"
	}
	return "cilock session " + verb + " --hook --adapter " + adapter
}

// SettingsPath is the Claude Code project settings file under root.
func SettingsPath(root string) string { return hookPath(root, targets[AdapterClaudeCode]) }

// HookPath is adapter's hook file under root.
func HookPath(root, adapter string) (string, error) {
	t, err := targetOf(adapter)
	if err != nil {
		return "", err
	}
	return hookPath(root, t), nil
}

func hookPath(root string, t target) string { return filepath.Join(root, t.dir, t.file) }

// Merge adds the adapter's hooks to settings, a JSON object (empty input is an
// empty object). It reports whether anything changed.
func Merge(settings []byte, adapter string) ([]byte, bool, error) {
	doc, hooks, err := load(settings)
	if err != nil {
		return nil, false, err
	}
	changed, err := dropLegacy(hooks, adapter)
	if err != nil {
		return nil, false, err
	}
	for _, ev := range Events {
		cmd := Command(adapter, ev)
		groups, err := groupsOf(hooks, ev)
		if err != nil {
			return nil, false, err
		}
		if hasCommand(groups, adapter, cmd, ev) {
			continue
		}
		hooks[ev] = append(groups, map[string]any{"hooks": []any{entry(adapter, cmd, ev)}})
		changed = true
	}
	if !changed {
		return settings, false, nil
	}
	doc["hooks"] = hooks
	out, err := render(doc)
	return out, true, err
}

// Remove deletes the adapter's hooks, and any group or event left empty. It
// reports whether anything changed.
func Remove(settings []byte, adapter string) ([]byte, bool, error) {
	doc, hooks, err := load(settings)
	if err != nil {
		return nil, false, err
	}
	changed, err := dropLegacy(hooks, adapter)
	if err != nil {
		return nil, false, err
	}
	for _, ev := range Events {
		dropped, err := drop(hooks, adapter, ev, Command(adapter, ev))
		if err != nil {
			return nil, false, err
		}
		changed = changed || dropped
	}
	if !changed {
		return settings, false, nil
	}
	if len(hooks) == 0 {
		delete(doc, "hooks")
	} else {
		doc["hooks"] = hooks
	}
	out, err := render(doc)
	return out, true, err
}

// dropLegacy removes the `cilock agent event` hooks of every legacy event.
// Only Claude Code ever had them: the old installer wrote no other harness, so
// a Codex hook running that command is the user's own and is left alone.
func dropLegacy(hooks map[string]any, adapter string) (bool, error) {
	if adapter != AdapterClaudeCode {
		return false, nil
	}
	changed := false
	for _, ev := range legacyEvents {
		dropped, err := drop(hooks, adapter, ev, legacyCommand(adapter))
		if err != nil {
			return false, err
		}
		changed = changed || dropped
	}
	return changed, nil
}

// drop removes cmd's managed entries on ev, and ev when that leaves it empty.
func drop(hooks map[string]any, adapter, ev, cmd string) (bool, error) {
	groups, err := groupsOf(hooks, ev)
	if err != nil {
		return false, err
	}
	kept, removed := prune(groups, adapter, cmd, ev)
	if !removed {
		return false, nil
	}
	if len(kept) == 0 {
		delete(hooks, ev)
	} else {
		hooks[ev] = kept
	}
	return true, nil
}

// prune drops cmd's entries from each group, and a group they leave empty.
func prune(groups []any, adapter, cmd, event string) ([]any, bool) {
	var kept []any
	removed := false
	for _, g := range groups {
		gm, _ := g.(map[string]any)
		if !managed(gm) {
			kept = append(kept, g)
			continue
		}
		entries, _ := gm["hooks"].([]any)
		left := withoutCommand(entries, adapter, cmd, event)
		if len(left) == len(entries) {
			kept = append(kept, g)
			continue
		}
		removed = true
		if len(left) > 0 {
			gm["hooks"] = left
			kept = append(kept, gm)
		}
	}
	return kept, removed
}

// entry is the one hook Merge writes for cmd on event: async unless event is
// in Sync, with adapter's budget for event. The timeout is a json.Number so it
// compares equal to the same entry decoded back by load.
func entry(adapter, cmd, event string) map[string]any {
	e := asyncEntry(cmd)
	if isSync(event) {
		delete(e, "async")
	}
	e["timeout"] = json.Number(strconv.Itoa(timeoutOf(adapter, event)))
	return e
}

// asyncEntry is the entry every event got before Sync existed.
func asyncEntry(cmd string) map[string]any {
	return map[string]any{"type": "command", "command": cmd, "async": true, "timeout": json.Number(strconv.Itoa(Timeout))}
}

// own reports an entry Merge wrote for cmd on event: entry(cmd, event), or,
// for the legacy `cilock agent event` command only, the async form an older
// install wrote on every event. A user's own async hook for a current command
// is theirs: Merge never wrote that form, so uninstall leaves it.
func own(e any, adapter, cmd, event string) bool {
	return same(e, entry(adapter, cmd, event)) || (strings.HasPrefix(cmd, legacyPrefix) && same(e, asyncEntry(cmd)))
}

// same reports an entry identical to want: every key, no others.
func same(e any, want map[string]any) bool {
	em, ok := e.(map[string]any)
	if !ok || len(em) != len(want) {
		return false
	}
	for k, v := range want {
		if em[k] != v {
			return false
		}
	}
	return true
}

func withoutCommand(entries []any, adapter, cmd, event string) []any {
	var left []any
	for _, e := range entries {
		if own(e, adapter, cmd, event) {
			continue
		}
		left = append(left, e)
	}
	return left
}

func load(settings []byte) (map[string]any, map[string]any, error) {
	doc := map[string]any{}
	if len(bytes.TrimSpace(settings)) > 0 {
		// UseNumber keeps every number the user wrote exactly as written: a
		// float64 round trip would rewrite an integer above 2^53.
		dec := json.NewDecoder(bytes.NewReader(settings))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return nil, nil, fmt.Errorf("the settings file is not a JSON object: %w", err)
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, nil, errors.New("the settings file holds more than one JSON value; refusing to overwrite it")
		}
		if doc == nil {
			return nil, nil, errors.New("the settings file is JSON null, not an object; refusing to overwrite it")
		}
	}
	hooks := map[string]any{}
	if raw, ok := doc["hooks"]; ok {
		h, ok := raw.(map[string]any)
		if !ok {
			return nil, nil, errors.New(`"hooks" in the settings file is not an object; refusing to overwrite it`)
		}
		hooks = h
	}
	return doc, hooks, nil
}

func groupsOf(hooks map[string]any, ev string) ([]any, error) {
	raw, ok := hooks[ev]
	if !ok {
		return nil, nil
	}
	groups, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("hooks.%s in the settings file is not a list; refusing to overwrite it", ev)
	}
	for _, g := range groups {
		gm, ok := g.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("hooks.%s holds a non-object entry; refusing to overwrite it", ev)
		}
		if raw, ok := gm["hooks"]; ok {
			if _, ok := raw.([]any); !ok {
				return nil, fmt.Errorf("hooks.%s has a group whose hooks are not a list; refusing to overwrite it", ev)
			}
		}
	}
	return groups, nil
}

// managed reports a group of the shape Merge writes: one that applies to every
// occurrence of the event, with no matcher.
func managed(gm map[string]any) bool {
	_, scoped := gm["matcher"]
	return !scoped
}

// hasCommand reports the current entry for cmd on event in a managed group.
func hasCommand(groups []any, adapter, cmd, event string) bool {
	for _, g := range groups {
		gm, _ := g.(map[string]any)
		if !managed(gm) {
			continue
		}
		entries, _ := gm["hooks"].([]any)
		for _, e := range entries {
			if same(e, entry(adapter, cmd, event)) {
				return true
			}
		}
	}
	return false
}

// render writes the object with two-space indentation and sorted keys.
func render(doc map[string]any) ([]byte, error) {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Install merges the hooks into the settings file of the repository holding
// dir. It returns the file path and whether it changed.
func Install(dir, adapter string) (string, bool, error) {
	return apply(dir, adapter, Merge)
}

// Uninstall removes them. It returns the file path and whether it changed.
func Uninstall(dir, adapter string) (string, bool, error) {
	return apply(dir, adapter, Remove)
}

func apply(dir, adapter string, op func([]byte, string) ([]byte, bool, error)) (string, bool, error) {
	root, err := repoRoot(dir)
	if err != nil {
		return "", false, err
	}
	t, err := targetOf(adapter)
	if err != nil {
		return "", false, err
	}
	path := hookPath(root, t)
	for _, p := range []string{filepath.Dir(path), path} {
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return path, false, fmt.Errorf("%s is a symbolic link; refusing to write through it", p)
		}
	}
	if err := refuseGlobal(path, t); err != nil {
		return path, false, err
	}
	cur, err := os.ReadFile(path) // #nosec G304 -- <repo root>/<harness dir>/<hook file>, symlinks refused above
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return path, false, err
	}
	out, changed, err := op(cur, adapter)
	if err != nil || !changed {
		return path, false, err
	}
	return path, true, writeAtomic(path, out)
}

// repoRoot walks up from dir to the nearest directory holding a .git entry.
func repoRoot(dir string) (string, error) {
	// Resolve the start first: walking up from a symlink would climb the
	// link's own parents, not the repository it points into.
	cur, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if cur, err = filepath.EvalSymlinks(cur); err != nil {
		return "", err
	}
	home, _ := os.UserHomeDir()
	for {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			if same, err := samePath(cur, home); home != "" && (err != nil || same) {
				return "", fmt.Errorf("the repository holding %s is rooted at the home directory; its hook file is the user's own, so the hooks would apply to every project", dir)
			}
			return cur, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("%s is not inside a Git repository; the hooks are repository-scoped", dir)
		}
		cur = parent
	}
}

// refuseGlobal refuses a hook file that is, or sits in a directory that is,
// the harness's user configuration directory: ~/.claude and
// $CLAUDE_CONFIG_DIR for Claude Code, ~/.codex and $CODEX_HOME for Codex. A
// dotfiles repository whose .claude or .codex is the target of one would
// otherwise put the hooks in every project. Without a home directory it
// cannot rule that out, so it refuses.
func refuseGlobal(path string, t target) error {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return fmt.Errorf("cannot locate the home directory to rule out writing the user's own hook file: %v", err)
	}
	dirs := []string{filepath.Join(home, t.homeDir)}
	if d := os.Getenv(t.env); d != "" {
		dirs = append(dirs, d)
	}
	for _, d := range dirs {
		global := filepath.Join(d, t.file)
		for _, pair := range [][2]string{{filepath.Dir(path), d}, {path, global}} {
			same, err := samePath(pair[0], pair[1])
			if err != nil {
				return fmt.Errorf("cannot rule out that %s is the user's own hook file (%s): %w", path, global, err)
			}
			if same {
				return fmt.Errorf("%s is the user's own hook file (%s); the hooks are repository-scoped", path, global)
			}
		}
	}
	return nil
}

// samePath reports two paths naming one file or directory: the same inode
// (a hard link) or the same canonical path, which also covers a path that
// does not exist yet. An error means it could not tell.
func samePath(a, b string) (bool, error) {
	ai, errA := os.Stat(a) // #nosec G703 -- stat only, to compare identities
	bi, errB := os.Stat(b) // #nosec G703 -- stat only, to compare identities
	if errA == nil && errB == nil && os.SameFile(ai, bi) {
		return true, nil
	}
	ca, err := canonical(a)
	if err != nil {
		return false, err
	}
	cb, err := canonical(b)
	if err != nil {
		return false, err
	}
	return ca == cb, nil
}

// maxLinks bounds the symlinks canonical follows, as the kernel bounds them.
const maxLinks = 40

// canonical is where a write to p would land: p made absolute, every symlink
// in the part that exists resolved, a dangling symlink followed to its target,
// and the part that does not exist appended as written.
func canonical(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	for range maxLinks {
		cur, rest := abs, ""
		for {
			if _, err := os.Lstat(cur); err == nil { // #nosec G703 -- lstat only, to find where a write would land
				break
			} else if !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				return abs, nil
			}
			rest = filepath.Join(filepath.Base(cur), rest)
			cur = parent
		}
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(real, rest), nil
		}
		// cur exists but does not resolve: it is a dangling symlink, since
		// every ancestor of an entry Lstat reached resolves. Follow it.
		target, err := os.Readlink(cur)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(cur), target)
		}
		abs = filepath.Join(target, rest)
	}
	return "", fmt.Errorf("%s: more than %d symbolic links", p, maxLinks)
}

func writeAtomic(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cilock-hooks-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(dst); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, dst)
}
