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
	if err := refuseLinks(p); err != nil {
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
	if err := refuseLinks(p); err != nil {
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
	p := filepath.Join(gitDir, filepath.FromSlash(DeclarationPath))
	if err := refuseLinks(p); err != nil {
		return err
	}
	err := os.Remove(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// refuseLinks refuses a symbolic link at the declaration file or at its
// directory, so a write or remove cannot be steered outside the git dir.
func refuseLinks(p string) error {
	for _, q := range []string{filepath.Dir(p), p} {
		if fi, err := os.Lstat(q); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link; refusing to use it", q)
		}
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

// Message carries the repository's comment marker, which the trailer parser
// and the emptiness check need. The caller reads it from the repository's
// config; Stamp itself reads no git config.
type Message struct {
	// CommentChar is the effective comment marker, core.commentString or
	// its alias core.commentChar, whichever is set last ("#" when unset or
	// "auto"). It may be more than one character.
	CommentChar string
}

// Stamp adds each trailer to the commit message in msgFile, unless the message
// already has a trailer with that key (any case), which is never replaced: a
// rebased, cherry-picked or amended commit keeps the stamp it was made with.
// A message git would treat as empty is left alone, so git still aborts the
// commit. Call it only for a message no editor will change afterwards.
//
// The message's own bytes are never rewritten. git interpret-trailers only
// reads it (--parse), to find the final trailer block and the keys in it;
// Stamp then appends the new lines itself, to that block or as a new
// paragraph. Rewriting with --in-place would normalize lines git reads as
// trailers, such as a bare URL ("https: //...").
func Stamp(ctx context.Context, msgFile string, trailers []Trailer, m Message) error {
	if len(trailers) == 0 {
		return nil
	}
	if m.CommentChar == "" || m.CommentChar == "auto" {
		m.CommentChar = "#"
	}
	for _, tr := range trailers {
		valid, ok := validators[tr.Key]
		if !ok {
			return fmt.Errorf("unknown trailer key %q", tr.Key)
		}
		if err := valid(tr.Value); err != nil {
			return err
		}
	}
	msg, err := os.ReadFile(msgFile) //nolint:gosec // G304,G703: the message file git passed to the hook
	if err != nil {
		return err
	}
	if emptyMessage(msg, m) {
		return nil
	}
	have, err := trailerKeys(ctx, msg, m)
	if err != nil {
		return err
	}
	hasBlock := len(have) > 0
	var add []string
	for _, tr := range trailers {
		if k := strings.ToLower(tr.Key); !have[k] {
			add = append(add, tr.Key+": "+tr.Value)
			have[k] = true // one stamp per key, as --if-exists doNothing kept
		}
	}
	if len(add) == 0 {
		return nil
	}
	out := insertTrailers(string(msg), strings.Join(add, "\n"), hasBlock, m.CommentChar)
	return replaceFile(msgFile, []byte(out))
}

// insertTrailers puts lines where git's trailer parser will find them, and
// never inside a paragraph. git ignores comment lines (by the comment marker)
// when it looks for the trailer block, so the anchor is the message's last
// line that is neither blank nor a comment. When the message has a trailer
// block, the new lines join it right after that line. Otherwise they start a
// new paragraph after the end of the anchor's paragraph, so a paragraph such
// as a subject with a "#42" line under it stays whole. Every byte of the
// message is kept; only the new lines and the separator they need are added.
func insertTrailers(msg, lines string, joinBlock bool, comment string) string {
	// Nothing at or below git's scissors line is part of the message (git
	// discards it, `commit -v`), so the stamp goes above it.
	msg, below := cutScissors(msg, comment)
	return insertAbove(msg, lines, joinBlock, comment) + below
}

// scissorsSuffix is the text after the comment marker on git's scissors line.
const scissorsSuffix = " ------------------------ >8 ------------------------"

// cutScissors splits msg at git's scissors line, which with everything after
// it is not part of the commit message.
func cutScissors(msg, comment string) (above, below string) {
	off := 0
	for _, line := range strings.SplitAfter(msg, "\n") {
		if strings.TrimRight(line, "\r\n") == comment+scissorsSuffix {
			return msg[:off], msg[off:]
		}
		off += len(line)
	}
	return msg, ""
}

func insertAbove(msg, lines string, joinBlock bool, comment string) string {
	parts := strings.SplitAfter(msg, "\n")
	blank := func(i int) bool { return strings.TrimSpace(parts[i]) == "" }
	anchor := -1
	for i := range parts {
		if !blank(i) && !strings.HasPrefix(parts[i], comment) {
			anchor = i
		}
	}
	if anchor < 0 {
		return msg
	}
	end := anchor
	if !joinBlock {
		for end+1 < len(parts) && !blank(end+1) {
			end++
		}
	}
	head := strings.Join(parts[:end+1], "")
	tail := strings.Join(parts[end+1:], "")
	if !strings.HasSuffix(head, "\n") {
		head += "\n"
	}
	sep := "\n"
	if joinBlock {
		sep = ""
	}
	return head + sep + lines + "\n" + tail
}

// replaceFile writes data to a temporary file beside path and renames it over
// path, so a failed write (a full disk) leaves the original message whole.
func replaceFile(path string, data []byte) error {
	info, err := os.Stat(path) //nolint:gosec // G703: the message file git passed to the hook
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cilock-stamp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }() //nolint:gosec // G703: the temporary file we just created; a no-op after the rename
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path) //nolint:gosec // G703: a temporary file we created beside the message file git passed
}

// trailerKeys returns the lower-cased keys of the message's final trailer
// block, as git parses it. git runs with no config file, outside any
// repository (a fresh empty directory with its parent as the discovery
// ceiling), so no trailer.* setting (a separator, a key alias) changes the
// answer; only the comment marker is the repository's. --no-divider keeps a
// Markdown "---" line in a body from being read as a patch divider.
func trailerKeys(ctx context.Context, msg []byte, m Message) (map[string]bool, error) {
	dir, err := os.MkdirTemp("", "cilock-stamp-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	// A one-character marker goes in as core.commentChar, which every git
	// reads; core.commentString (git 2.45 and later) is needed only for a
	// longer one.
	key := "core.commentChar"
	if len(m.CommentChar) > 1 {
		key = "core.commentString"
	}
	cmd := exec.CommandContext(ctx, "git", "-c", key+"="+m.CommentChar, "interpret-trailers", "--parse", "--no-divider") // #nosec G204 -- fixed arguments; the comment marker is a git config value
	cmd.Dir = dir
	cmd.Env = append(configFreeEnv(), "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
	cmd.Stdin = bytes.NewReader(msg)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git interpret-trailers: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	keys := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, _, ok := strings.Cut(line, ":"); ok {
			keys[strings.ToLower(strings.TrimSpace(k))] = true
		}
	}
	return keys, nil
}

// emptyMessage reports a message with nothing but blank lines, Signed-off-by
// lines (git's rest_is_empty, so `git commit -s -F <empty file>` still
// aborts) and comment lines. Whether git keeps comment lines depends on a
// cleanup mode a hook cannot see (an editor, --cleanup, commit.cleanup), so
// a message made only of them is never stamped: stamping it could turn a
// message git would abort into a trailer-only commit. A comment-only message
// git does keep is committed unstamped, which admission sees.
func emptyMessage(msg []byte, m Message) bool {
	above, _ := cutScissors(string(msg), m.CommentChar)
	for _, line := range strings.Split(above, "\n") {
		if strings.HasPrefix(line, m.CommentChar) {
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Signed-off-by:") {
			continue
		}
		return false
	}
	return true
}

// configFreeEnv is the process environment with git's repository and config
// variables removed and every config file turned off, so a git command run
// with it reads no trailer.* or other settings.
func configFreeEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "GIT_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
}
