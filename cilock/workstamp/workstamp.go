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

// Package workstamp records the work a worktree's commits belong to and
// stamps it on each commit message as a git trailer, `Work: <key>`.
//
// It is the git layer of docs/design/planned/agent-plugin-portability.md
// (section 4.1): any agent that commits with the git CLI gets the stamp from a
// prepare-commit-msg hook, whether or not it has hooks of its own. The
// declaration is the agent's word, so the stamp is a Declared fact; admission
// decides what it is worth.
package workstamp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// KeyWork is the trailer key for declared work (F9's `work=<key>`).
const KeyWork = "Work"

// DeclarationPath is the declaration file, relative to the worktree's own git
// dir (`git rev-parse --absolute-git-dir`). A linked worktree has its own git
// dir, so each worktree declares on its own.
const DeclarationPath = "cilock/work"

// keyRE is the declaration grammar: "none" (work with no ticket), a tracker key
// (ENG-123), a GitHub issue in this repository (#42) or another (owner/repo#42),
// or an agent's own task id (task:7f3c9e2a). Nothing in it can end a trailer
// line or start another one.
var keyRE = regexp.MustCompile(`^(none|[A-Z][A-Z0-9]{0,15}-[0-9]{1,9}|#[0-9]{1,9}|[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}#[0-9]{1,9}|task:[a-z0-9][a-z0-9-]{0,63})$`)

// ValidKey reports whether k is a declaration this package will record and stamp.
func ValidKey(k string) error {
	if !keyRE.MatchString(k) {
		return fmt.Errorf("%q is not a work key: use an issue key (ENG-123), #42, owner/repo#42, task:<id>, or none", k)
	}
	return nil
}

// Declare records key as the work of the worktree whose git dir is gitDir.
func Declare(gitDir, key string) error {
	if err := ValidKey(key); err != nil {
		return err
	}
	p := filepath.Join(gitDir, filepath.FromSlash(DeclarationPath))
	if err := refuseLink(p); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".work-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.WriteString(key + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Rename replaces a link at p rather than following it.
	return os.Rename(name, p)
}

// Declared returns the worktree's declaration, or "" when there is none. A
// file that does not hold exactly one valid key is an error, never a stamp.
func Declared(gitDir string) (string, error) {
	p := filepath.Join(gitDir, filepath.FromSlash(DeclarationPath))
	if err := refuseLink(p); err != nil {
		return "", err
	}
	b, err := os.ReadFile(p) // #nosec G304 -- fixed name under the git dir; links refused above
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	key := strings.TrimSuffix(string(b), "\n")
	if err := ValidKey(key); err != nil {
		return "", fmt.Errorf("the work declaration %s is unreadable (%w): run cilock work declare again", p, err)
	}
	return key, nil
}

// Clear removes the declaration. Clearing when nothing is declared is not an error.
func Clear(gitDir string) error {
	err := os.Remove(filepath.Join(gitDir, filepath.FromSlash(DeclarationPath)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func refuseLink(p string) error {
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link; refusing to use it", p)
	}
	return nil
}

// Trailer is one trailer to stamp.
type Trailer struct {
	Key   string
	Value string
}

// validators holds the value grammar per trailer key. A key not listed here is
// never stamped.
var validators = map[string]func(string) error{
	KeyWork: ValidKey,
}

// Stamp adds each trailer to the commit message in msgFile, unless the message
// already has a trailer with that key (any case), which is never replaced: a
// rebased, cherry-picked or amended commit keeps the stamp it was made with.
// It uses git's own trailer grammar (git interpret-trailers), so comment
// lines and the `commit -v` scissors line are handled as git handles them.
func Stamp(ctx context.Context, msgFile string, trailers []Trailer) error {
	if len(trailers) == 0 {
		return nil
	}
	args := []string{"interpret-trailers", "--in-place", "--if-exists", "doNothing"}
	for _, tr := range trailers {
		valid, ok := validators[tr.Key]
		if !ok {
			return fmt.Errorf("unknown trailer key %q", tr.Key)
		}
		if err := valid(tr.Value); err != nil {
			return err
		}
		args = append(args, "--trailer", tr.Key+": "+tr.Value)
	}
	args = append(args, "--", msgFile)
	cmd := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- fixed git subcommand; values validated above
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git interpret-trailers: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
