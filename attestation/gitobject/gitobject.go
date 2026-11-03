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

// Package gitobject reads one file from a git commit with every object on
// the way verified: the git binary is used only as an object store, and each
// object it returns is refused unless "<type> <len>\0<bytes>" hashes to the
// id that was asked for. So the commit -> tree -> blob chain a caller signs is
// checked here, not taken on git's word. The only caller-chosen string that
// reaches git is a revision, passed after --end-of-options; a path never
// reaches git at all (it is matched against tree entry names).
//
// It shells out rather than using go-git because go-git v5 refuses a
// repository with extensions.worktreeConfig under format version 0
// (plugins/attestors/git/open_repository.go), which the Judge checkout has.
package gitobject

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // G505: git object ids are SHA-1; they are recomputed to bind bytes to the id git named
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// MaxTreeBytes bounds one tree or commit object read: room for any real
// tree without letting a hostile object exhaust memory.
const MaxTreeBytes = 16 << 20

var (
	// ErrTooLarge: the object is over the caller's limit.
	ErrTooLarge = errors.New("object exceeds the read limit")
	// ErrMismatch: an object's bytes do not hash to its id, or do not parse.
	ErrMismatch = errors.New("git object failed verification")
	// ErrBadRevision: the revision is refused or does not name a commit.
	ErrBadRevision = errors.New("revision does not resolve to a commit")
)

// PathKind is why a path does not name a regular file at a commit.
type PathKind string

const (
	PathAbsent     PathKind = "absent"
	PathSymlink    PathKind = "symlink"
	PathSubmodule  PathKind = "submodule"
	PathNotRegular PathKind = "not a regular file"
)

// PathError reports a path that is absent, a symlink, a submodule or not a
// regular file at the commit; Prefix is the component where it stopped.
type PathError struct {
	Kind   PathKind
	Prefix string
	Commit string
}

func (e *PathError) Error() string {
	return fmt.Sprintf("path %q is %s at commit %s", e.Prefix, e.Kind, e.Commit)
}

// Reader returns the raw content of one object of the given type. It is an
// interface so a test can substitute a store that lies.
type Reader interface {
	ReadObject(ctx context.Context, kind, oid string, limit int64) ([]byte, error)
}

// CLI runs the git binary against one repository directory.
type CLI struct {
	Dir string
}

func gitEnv() []string {
	return append(os.Environ(),
		// A replace ref would make cat-file return another object's bytes;
		// the hash check would refuse them, but do not ask for them at all.
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
	)
}

func (g CLI) output(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", g.Dir}, args...)...) //nolint:gosec // G204: fixed subcommands; the only caller string is a revision, after --end-of-options
	cmd.Env = gitEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimRight(string(out), "\n"), nil
}

// ReadObject implements Reader with `git cat-file <kind> <oid>`, reading at
// most limit bytes.
func (g CLI) ReadObject(ctx context.Context, kind, oid string, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, ErrTooLarge
	}
	// Read one byte past the limit to tell "exactly limit" from "over it".
	// At math.MaxInt64 limit+1 would wrap negative and LimitReader would
	// read nothing, so that limit reads to EOF instead.
	readCap := limit
	if limit < math.MaxInt64 {
		readCap = limit + 1
	}
	cmd := exec.CommandContext(ctx, "git", "-C", g.Dir, "cat-file", kind, oid) //nolint:gosec // G204: kind is a constant and oid is validated 40-hex
	cmd.Env = gitEnv()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, readCap))
	if int64(len(data)) > limit || readErr != nil {
		// git may still be writing: kill it rather than Wait on a full pipe.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if readErr != nil {
			return nil, readErr
		}
		return nil, ErrTooLarge
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("git cat-file %s %s: %w: %s", kind, oid, err, strings.TrimSpace(stderr.String()))
	}
	return data, nil
}

// Toplevel is the work tree root containing Dir.
func (g CLI) Toplevel(ctx context.Context) (string, error) {
	return g.output(ctx, "rev-parse", "--show-toplevel")
}

// ResolveCommit turns a revision into a full commit id, once. A revision
// that is empty, starts with '-' or holds whitespace or a control character
// is refused before git sees it.
func (g CLI) ResolveCommit(ctx context.Context, rev string) (string, error) {
	if rev == "" || strings.HasPrefix(rev, "-") || strings.IndexFunc(rev, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return "", fmt.Errorf("%w: %s is empty, starts with '-' or holds whitespace", ErrBadRevision, strconv.Quote(rev))
	}
	out, err := g.output(ctx, "rev-parse", "--verify", "--quiet", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrBadRevision, strconv.Quote(rev), err)
	}
	if !IsHex(out, 40) {
		return "", fmt.Errorf("%w: %s resolved to %q, not a 40-hex SHA-1 id", ErrBadRevision, strconv.Quote(rev), out)
	}
	return out, nil
}

// ConfigValue returns a config key as written (no insteadOf rewriting), or
// "" when the key is verified absent (git config exits 1). Any other
// failure is an error, never "absent".
func (g CLI) ConfigValue(ctx context.Context, key string) (string, error) {
	out, err := g.output(ctx, "config", "--get", key)
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return "", nil
	}
	return out, err
}

// ObjectID is git's SHA-1 object id for content of the given type.
func ObjectID(kind string, data []byte) string {
	h := sha1.New() //nolint:gosec // G401: git's object id function
	_, _ = fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// IsHex reports whether s is exactly n lowercase hex characters.
func IsHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// verified reads an object and refuses it unless its bytes hash to oid.
func verified(ctx context.Context, r Reader, kind, oid string, limit int64) ([]byte, error) {
	if !IsHex(oid, 40) {
		return nil, fmt.Errorf("%w: %s id %q is not 40 lowercase hex (only SHA-1 repositories are supported)", ErrMismatch, kind, oid)
	}
	data, err := r.ReadObject(ctx, kind, oid, limit)
	if err != nil {
		return nil, err
	}
	if got := ObjectID(kind, data); got != oid {
		return nil, fmt.Errorf("%w: git returned a %s whose bytes hash to %s, not the requested %s", ErrMismatch, kind, got, oid)
	}
	return data, nil
}

type entry struct {
	mode string
	oid  string
}

// findEntry parses a raw tree object and returns the entry named exactly name.
func findEntry(tree []byte, name string) (entry, bool, error) {
	for len(tree) > 0 {
		sp := bytes.IndexByte(tree, ' ')
		if sp < 0 {
			return entry{}, false, fmt.Errorf("%w: tree entry has no mode separator", ErrMismatch)
		}
		mode := string(tree[:sp])
		tree = tree[sp+1:]
		nul := bytes.IndexByte(tree, 0)
		if nul < 0 || len(tree) < nul+1+20 {
			return entry{}, false, fmt.Errorf("%w: truncated tree entry", ErrMismatch)
		}
		got := string(tree[:nul])
		oid := hex.EncodeToString(tree[nul+1 : nul+21])
		tree = tree[nul+21:]
		if got == name {
			return entry{mode: mode, oid: oid}, true, nil
		}
	}
	return entry{}, false, nil
}

func kindOf(mode string) PathKind {
	switch mode {
	case "120000":
		return PathSymlink
	case "160000":
		return PathSubmodule
	default:
		return PathNotRegular
	}
}

// BlobAtPath walks commit -> tree -> ... -> blob for a slash-separated path,
// verifying every object, and returns the blob id and its bytes. Only a
// regular file (100644, 100755) is returned; every intermediate component
// must be a tree. A blob over maxBlob is ErrTooLarge.
func BlobAtPath(ctx context.Context, r Reader, commit, path string, maxBlob int64) (string, []byte, error) {
	commitBytes, err := verified(ctx, r, "commit", commit, MaxTreeBytes)
	if err != nil {
		return "", nil, err
	}
	line, _, _ := bytes.Cut(commitBytes, []byte("\n"))
	tree, ok := bytes.CutPrefix(line, []byte("tree "))
	if !ok || !IsHex(string(tree), 40) {
		return "", nil, fmt.Errorf("%w: commit object does not start with a tree line", ErrMismatch)
	}
	oid := string(tree)
	parts := strings.Split(path, "/")
	for i, part := range parts {
		treeBytes, err := verified(ctx, r, "tree", oid, MaxTreeBytes)
		if err != nil {
			return "", nil, err
		}
		e, ok, err := findEntry(treeBytes, part)
		if err != nil {
			return "", nil, err
		}
		prefix := strings.Join(parts[:i+1], "/")
		switch {
		case !ok:
			return "", nil, &PathError{Kind: PathAbsent, Prefix: prefix, Commit: commit}
		case i < len(parts)-1 && e.mode == "40000":
			oid = e.oid
			continue
		case i < len(parts)-1 && kindOf(e.mode) == PathNotRegular:
			return "", nil, &PathError{Kind: PathAbsent, Prefix: prefix, Commit: commit}
		case e.mode != "100644" && e.mode != "100755":
			return "", nil, &PathError{Kind: kindOf(e.mode), Prefix: prefix, Commit: commit}
		}
		data, err := verified(ctx, r, "blob", e.oid, maxBlob)
		if err != nil {
			return "", nil, err
		}
		return e.oid, data, nil
	}
	return "", nil, &PathError{Kind: PathAbsent, Prefix: path, Commit: commit}
}
