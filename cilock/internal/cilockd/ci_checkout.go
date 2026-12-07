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

package cilockd

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- git object ids are SHA-1; this compares against them, it does not authenticate
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var ciCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// VerifyCICheckout confirms dir is the top of a git checkout whose files are
// exactly commit's tree, before the first exec. dir comes from the registered
// workspace, never from a request. The repository is the agent's and the
// daemon is not, so nothing here asks git to judge the working tree: git
// status trusts the index (assume-unchanged hides a modified file) and runs
// clean and process filters from the repository's own configuration as the
// daemon's uid. git is asked only for the commit and the commit's tree, which
// read objects; the daemon hashes the files itself and compares them to the
// tree. A file in the checkout that the tree lacks must be ignored by the
// ignore rules alone (check-ignore --no-index, so the index cannot hide it);
// ignored files are tolerated here and are why a run executes an export of the
// commit and not this directory (design doc D8).
func VerifyCICheckout(ctx context.Context, dir, commit string) error {
	if !ciCommit.MatchString(commit) {
		return errors.New("the commit is not a 40-digit lowercase SHA-1")
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("the checkout path is not a clean absolute path")
	}
	top, err := ciGit(ctx, dir, "", "rev-parse", "--show-toplevel")
	if err != nil {
		return errors.New("the directory is not a git checkout")
	}
	a, errA := filepath.EvalSymlinks(strings.TrimSpace(top))
	b, errB := filepath.EvalSymlinks(dir)
	if errA != nil || errB != nil || a != b {
		return errors.New("the directory is not the top of its checkout")
	}
	head, err := ciGit(ctx, dir, "", "rev-parse", "HEAD")
	if err != nil || strings.TrimSpace(head) != commit {
		return errors.New("the checkout is not at the commit the run was admitted for")
	}
	listing, err := ciGit(ctx, dir, "", "ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return errors.New("the commit's tree could not be read")
	}
	tracked, err := checkTracked(ctx, dir, listing)
	if err != nil {
		return err
	}
	return checkExtras(ctx, dir, tracked)
}

// ciGit runs git in dir with an environment built here, and with the
// configuration that can launch a program switched off. stdin may be empty.
func ciGit(ctx context.Context, dir, stdin string, args ...string) (string, error) {
	full := append([]string{
		"-C", dir, "-c", "safe.directory=" + dir, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
	}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) // #nosec G204 -- fixed arguments, dir checked by the caller
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=none", "LC_ALL=C"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.String(), nil
}

// checkTracked compares every entry of an `ls-tree -r -z` listing to the file
// on disk: kind, executable bit and git blob id. It returns the tracked paths.
func checkTracked(ctx context.Context, dir, listing string) (map[string]bool, error) {
	tracked := map[string]bool{}
	for _, rec := range strings.Split(listing, "\x00") {
		if rec == "" {
			continue
		}
		meta, path, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 || f[1] != "blob" {
			return nil, errors.New("the commit holds a submodule or an entry the check does not model")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := checkEntry(filepath.Join(dir, filepath.FromSlash(path)), f[0], f[2]); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		tracked[path] = true
	}
	if len(tracked) == 0 {
		return nil, errors.New("the commit's tree is empty")
	}
	return tracked, nil
}

func checkEntry(p, mode, want string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return errors.New("a tracked file is missing")
	}
	var r io.Reader
	var size int64
	switch mode {
	case "120000":
		if fi.Mode()&fs.ModeSymlink == 0 {
			return errors.New("a tracked symlink is not a symlink")
		}
		target, err := os.Readlink(p)
		if err != nil {
			return err
		}
		r, size = strings.NewReader(target), int64(len(target))
	case "100644", "100755":
		if !fi.Mode().IsRegular() || (mode == "100755") != (fi.Mode().Perm()&0o100 != 0) {
			return errors.New("a tracked file's kind or executable bit differs")
		}
		f, err := openNoBlock(p)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		if fi, err = f.Stat(); err != nil || !fi.Mode().IsRegular() {
			return errors.New("a tracked file stopped being a regular file")
		}
		r, size = f, fi.Size()
	default:
		return errors.New("an entry mode the check does not model")
	}
	h := sha1.New() // #nosec G401 -- a git blob id, compared, not trusted for authenticity
	_, _ = fmt.Fprintf(h, "blob %d\x00", size)
	n, err := io.Copy(h, r)
	if err != nil || n != size {
		return errors.New("the file changed while it was read")
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("a tracked file differs from the commit")
	}
	return nil
}

// checkExtras walks dir and refuses a file or symlink the tree does not hold
// unless the ignore rules alone ignore it.
func checkExtras(ctx context.Context, dir string, tracked map[string]bool) error {
	var extras []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		if rel == ".git" {
			return fs.SkipDir
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if !d.IsDir() && !tracked[filepath.ToSlash(rel)] {
			extras = append(extras, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return errors.New("the checkout could not be walked")
	}
	if len(extras) == 0 {
		return nil
	}
	ignored, err := ciGit(ctx, dir, strings.Join(extras, "\x00")+"\x00", "check-ignore", "--no-index", "-z", "--stdin")
	set := map[string]bool{}
	for _, p := range strings.Split(ignored, "\x00") {
		set[p] = true
	}
	if err != nil && ignored != "" { // exit 1 with no output means nothing was ignored
		return errors.New("the ignore rules could not be read")
	}
	for _, p := range extras {
		if !set[p] {
			return fmt.Errorf("%s is neither tracked nor ignored", p)
		}
	}
	return nil
}
