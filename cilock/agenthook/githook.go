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
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The commit trailer floor (docs/design/planned/agent-sessions.md 13.1): a
// prepare-commit-msg hook stamps `Agent-Session: <session id>` on a commit
// made while the agent's session is live. The hook never stops a commit: it
// runs cilock only when cilock is installed and always exits 0.
//
// This file installs and removes the hook. What the hook runs, cilock session
// trailer, decides from the message source git hands prepare-commit-msg
// (docs/design/planned/agent-sessions-s2.md).

// CommitHookName is the hook git runs, with the message's source, before it
// opens the editor.
const CommitHookName = "prepare-commit-msg"

// commitHookMarker names the version of the hook this package writes.
const commitHookMarker = "# cilock-agent-session-trailer v1"

// CommitHook is the hook's content.
const CommitHook = "#!/bin/sh\n" + commitHookMarker + "\n" +
	"# Installed by `cilock session hook install`. Stamps Agent-Session: on a commit made in a live\n" +
	"# agent session. It never stops a commit.\n" +
	"command -v cilock >/dev/null 2>&1 && cilock session trailer \"$1\" \"$2\" >/dev/null 2>&1\n" +
	"exit 0\n"

// ownedHooks are the exact hooks this package has written. A file at the
// hook's path is cilock's only when it is byte for byte one of them: a hook
// the user edited, even one that kept the marker, is the user's and is never
// replaced or removed.
var ownedHooks = []string{CommitHook}

func owned(hook string) bool { return slices.Contains(ownedHooks, hook) }

// ErrNotOurHook is returned for a hook file this package did not write.
var ErrNotOurHook = errors.New("a prepare-commit-msg hook that cilock did not write is already installed; it is left alone (to chain it, add this line near the top of that hook, before any command that can reject the commit: { command -v cilock >/dev/null 2>&1 && cilock session trailer \"$1\" \"${2-}\"; } || :)")

// gitRepoSelection are the variables that make git read a repository other
// than the one -C names. Configuration overrides (GIT_CONFIG_PARAMETERS,
// GIT_CONFIG_COUNT and its keys and values) are kept: a core.hooksPath set
// there is where git will run the hook. So are the discovery limits
// (GIT_CEILING_DIRECTORIES, GIT_DISCOVERY_ACROSS_FILESYSTEM), which keep git
// from walking up into an enclosing repository.
var gitRepoSelection = []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
	"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE"}

func withoutGitRepoSelection(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(gitRepoSelection, name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// HooksDir is the directory git runs the hooks of the repository holding dir
// from: core.hooksPath when set, else the common git directory's hooks, which
// every linked worktree shares.
func HooksDir(dir string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// #nosec G204 -- fixed argv, no shell; dir is a path the operator named
	c := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	c.Env = withoutGitRepoSelection(os.Environ())
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("finding the hooks directory of %s: %w: %s", dir, err, strings.TrimSpace(stderr.String()))
	}
	p := strings.TrimSpace(string(out))
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("git named the hooks directory %q, not an absolute path", p)
	}
	return p, nil
}

// InstallCommitHook writes CommitHook into the hooks directory of the
// repository holding dir. It returns the hook's path and whether it changed.
func InstallCommitHook(dir string) (string, bool, error) {
	hooks, err := HooksDir(dir)
	if err != nil {
		return "", false, err
	}
	path := filepath.Join(hooks, CommitHookName)
	cur, exists, err := readHook(path)
	switch {
	case err != nil:
		return path, false, err
	case cur == CommitHook:
		changed, err := restoreExec(path)
		return path, changed, err
	case exists && !owned(cur):
		return path, false, fmt.Errorf("%s: %w", path, ErrNotOurHook)
	}
	if err := os.MkdirAll(hooks, 0o755); err != nil { // #nosec G301 -- git's own hooks directory mode
		return path, false, err
	}
	tmp, err := os.CreateTemp(hooks, ".cilock-hook-*")
	if err != nil {
		return path, false, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(CommitHook); err != nil {
		_ = tmp.Close()
		return path, false, err
	}
	if err := tmp.Chmod(0o755); err != nil { // #nosec G302 -- a hook git executes
		_ = tmp.Close()
		return path, false, err
	}
	if err := tmp.Close(); err != nil {
		return path, false, err
	}
	return path, true, os.Rename(tmp.Name(), path)
}

// restoreExec makes the installed hook executable again, reporting whether it
// had to: git skips a hook its owner cannot execute. It adds execute where the
// file is readable and changes nothing else, so a 0700 or 0750 hook keeps
// its mode.
func restoreExec(path string) (bool, error) {
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm()&0o100 != 0 {
		return false, err
	}
	perm := fi.Mode().Perm()
	return true, os.Chmod(path, perm|(perm&0o444)>>2) // #nosec G302 -- a hook git executes
}

// UninstallCommitHook removes the hook InstallCommitHook wrote, and nothing
// else. It returns the hook's path and whether it changed.
func UninstallCommitHook(dir string) (string, bool, error) {
	hooks, err := HooksDir(dir)
	if err != nil {
		return "", false, err
	}
	path := filepath.Join(hooks, CommitHookName)
	cur, exists, err := readHook(path)
	switch {
	case err != nil:
		return path, false, err
	case !exists:
		return path, false, nil
	case !owned(cur):
		return path, false, fmt.Errorf("%s: %w", path, ErrNotOurHook)
	}
	return path, true, os.Remove(path)
}

// readHook is the hook file's content and whether it exists (an empty file is
// a hook someone wrote). A symlink or anything but a regular file is refused
// rather than followed.
func readHook(path string) (string, bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	if !fi.Mode().IsRegular() {
		return "", true, fmt.Errorf("%s is not a regular file; refusing to touch it", path)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the repository's own hook path, checked regular above
	return string(b), true, err
}
