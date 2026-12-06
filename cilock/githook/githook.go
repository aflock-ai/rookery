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
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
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
	ActionUpdated   Action = "made executable"
	ActionUnchanged Action = "unchanged"
	ActionChained   Action = "already called from your own hook"
	ActionRemoved   Action = "removed"
	ActionKept      Action = "kept (not written by cilock)"
)

// ConflictError is a hook cilock did not write.
type ConflictError struct {
	Path string
	// NotExecutable is set when the hook calls cilock git stamp but git
	// would skip it.
	NotExecutable bool
}

func (e *ConflictError) Error() string {
	if e.NotExecutable {
		return fmt.Sprintf("%s calls cilock git stamp but is not executable, so git skips it: make it executable (chmod +x)", e.Path)
	}
	return fmt.Sprintf("%s already exists and cilock did not write it. To stamp commits, add this line to it near the top, before the line that runs your hook manager, so the manager's exit status still decides the commit:\n\n    %s\n\nthen run this command again", e.Path, ChainLine)
}

// Install writes the hook into hooksDir (`git rev-parse --git-path hooks`).
// It reports success only for a hook git will run: executable, and either
// cilock's own or one with an uncommented stamp line.
func Install(hooksDir string) (Action, error) {
	p := filepath.Join(hooksDir, HookName)
	act, err := install(hooksDir, p)
	if err != nil {
		return "", err
	}
	// Every success is checked the same way: git must be able to run the
	// hook as this user. A noexec mount takes a chmod and a link and still
	// refuses to execute.
	if !runnable(p) {
		return "", fmt.Errorf("%s is in place but this user cannot execute it (is the file system mounted noexec?), so git would skip it and commits would go unstamped", p)
	}
	return act, nil
}

func install(hooksDir, p string) (Action, error) {
	cur, err := readHook(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ActionWrote, publish(hooksDir, p)
	case err != nil:
		return "", err
	case string(cur) == Script && runnable(p):
		return ActionUnchanged, nil
	case string(cur) == Script:
		// cilock's own bytes without the execute bit: git skips it, so fix it.
		if err := os.Chmod(p, 0o755); err != nil { // #nosec G302 -- git runs hooks only when they are executable
			return "", err
		}
		return ActionUpdated, nil
	case callsStamp(cur) && runnable(p):
		return ActionChained, nil
	case callsStamp(cur):
		return "", &ConflictError{Path: p, NotExecutable: true}
	default:
		return "", &ConflictError{Path: p}
	}
}

// callsStamp reports a line that runs cilock git stamp as a command: the
// line starts with it (ChainLine and its variants), or is cilock's own
// "command -v cilock ... && cilock git stamp" line. A mention anywhere else,
// such as in a trailing comment, does not count, and neither does a line
// after an exec, which the shell never reaches.
func callsStamp(script []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(script))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "exec" || strings.HasPrefix(line, "exec ") {
			// The shell never comes back from exec: nothing below it runs.
			return false
		}
		if strings.HasPrefix(line, "cilock git stamp ") {
			return true
		}
		if strings.HasPrefix(line, "command -v cilock ") {
			if _, rest, ok := strings.Cut(line, "&& "); ok && strings.HasPrefix(rest, "cilock git stamp ") {
				return true
			}
		}
	}
	return false
}

// publish writes Script to a temporary file and links it into place. A link
// fails when the destination exists, so a hook another tool created after
// Install looked is never overwritten. Where links are not supported it falls
// back to an exclusive create, which keeps that guarantee.
func publish(hooksDir, p string) error {
	if err := os.MkdirAll(hooksDir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(hooksDir, ".cilock-hook-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.WriteString(Script); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil { // #nosec G302 -- git runs hooks only when they are executable
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	err = os.Link(name, p)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrExist):
		return &ConflictError{Path: p}
	}
	// A file system without hard links (exFAT, some network mounts): create
	// the hook exclusively instead, which fails the same way when a hook
	// already exists.
	return createExclusive(p)
}

// createExclusive writes Script to p only if p does not exist.
func createExclusive(p string) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755) // #nosec G302 G304 -- git runs hooks only when they are executable; p is the hooks dir git names
	if errors.Is(err, fs.ErrExist) {
		return &ConflictError{Path: p}
	}
	if err != nil {
		return err
	}
	if _, err := f.WriteString(Script); err != nil {
		_ = f.Close()
		_ = os.Remove(p)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(p)
		return err
	}
	return nil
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
