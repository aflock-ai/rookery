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

// Package githook installs and removes the prepare-commit-msg hook that runs
// `cilock git stamp` (docs/design/planned/agent-plugin-portability.md 4.1).
//
// prepare-commit-msg is the one commit hook `git commit --no-verify` does not
// skip (githooks(5)). The hook it writes always exits 0, because a failing
// prepare-commit-msg aborts the commit. It never overwrites or removes a hook
// it did not write: a repository whose hook belongs to a hook manager gets a
// refusal naming the one line to add to that hook.
package githook

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// HookName is the git hook this package manages.
const HookName = "prepare-commit-msg"

// ChainLine is what a hook cilock did not write needs to stamp commits.
const ChainLine = `cilock git stamp "$@" || true`

// Script is the whole hook cilock writes. It finds cilock on PATH, as
// `cilock git configure` does for signing (gpg.x509.program=cilock).
const Script = `#!/bin/sh
# Written by cilock git hooks install. It adds the work declared with
# cilock work declare to each commit message, and never stops a commit.
command -v cilock >/dev/null 2>&1 && ` + ChainLine + `
exit 0
`

// Action is what Install or Uninstall did.
type Action string

const (
	ActionWrote     Action = "wrote"
	ActionUnchanged Action = "unchanged"
	ActionChained   Action = "already called from your own hook"
	ActionRemoved   Action = "removed"
	ActionKept      Action = "kept (not written by cilock)"
)

// ConflictError is a hook cilock did not write.
type ConflictError struct{ Path string }

func (e *ConflictError) Error() string {
	return fmt.Sprintf("%s already exists and cilock did not write it. To stamp commits, add this line to it:\n\n    %s\n\nthen run this command again", e.Path, ChainLine)
}

// Install writes the hook into hooksDir (`git rev-parse --git-path hooks`).
func Install(hooksDir string) (Action, error) {
	p := filepath.Join(hooksDir, HookName)
	cur, err := readHook(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return "", err
	case string(cur) == Script:
		return ActionUnchanged, nil
	case bytes.Contains(cur, []byte(ChainLine)):
		return ActionChained, nil
	default:
		return "", &ConflictError{Path: p}
	}
	if err := os.MkdirAll(hooksDir, 0o750); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(hooksDir, ".cilock-hook-*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.WriteString(Script); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o755); err != nil { // #nosec G302 -- git runs hooks only when they are executable
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(name, p); err != nil {
		return "", err
	}
	return ActionWrote, nil
}

// Uninstall removes the hook only when it is byte for byte the one Install
// writes.
func Uninstall(hooksDir string) (Action, error) {
	p := filepath.Join(hooksDir, HookName)
	cur, err := readHook(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ActionUnchanged, nil
	case err != nil:
		return "", err
	case string(cur) != Script:
		return ActionKept, nil
	}
	if err := os.Remove(p); err != nil {
		return "", err
	}
	return ActionRemoved, nil
}

// readHook reads the hook, refusing anything but a regular file.
func readHook(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (a symbolic link or directory); refusing to touch it", p)
	}
	return os.ReadFile(p) // #nosec G304 -- the hooks dir git names, regular file checked above
}
