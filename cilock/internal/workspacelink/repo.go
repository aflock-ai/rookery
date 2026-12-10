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

package workspacelink

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// ErrObjects wraps every refusal about pushed objects.
var ErrObjects = errors.New("workspacelink: objects")

func objErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrObjects, fmt.Sprintf(format, args...))
}

// repo is the node's checkout. Every git call runs with the user and system
// config and every hook off: a bundle is untrusted bytes, and nothing in it
// may reach a configured command.
type repo struct{ dir string }

func (r repo) cmd(ctx context.Context, args ...string) *exec.Cmd {
	full := append([]string{"-C", r.dir, "-c", "core.hooksPath=" + os.DevNull,
		"-c", "fetch.fsckObjects=true", "-c", "protocol.allow=never", "-c", "protocol.file.allow=always"}, args...)
	c := exec.CommandContext(ctx, "git", full...) //nolint:gosec // fixed program; arguments are built here, the wire supplies only a validated sha and ref
	env := make([]string, 0, 8)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	c.Env = append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0")
	return c
}

func (r repo) run(ctx context.Context, args ...string) (string, error) {
	c := r.cmd(ctx, args...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, msg)
	}
	return out.String(), nil
}

// head returns the checked-out commit, or "" for a repository with none yet.
func (r repo) head(ctx context.Context) (string, error) {
	out, err := r.run(ctx, "rev-parse", "--verify", "-q", "HEAD^{commit}")
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 {
			return "", nil // unborn HEAD: rev-parse -q exits 1 with no output
		}
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// clean refuses a worktree whose tracked files differ from HEAD. Untracked
// files (build and module caches) are allowed.
func (r repo) clean(ctx context.Context) error {
	out, err := r.run(ctx, "status", "--porcelain=v1", "-z", "--untracked-files=no")
	if err != nil {
		return err
	}
	if out != "" {
		return objErr("tracked files differ from the checked-out commit")
	}
	return nil
}

// receive verifies the bundle at path, requires one of its heads to be exactly
// sha, fetches it, and checks sha out detached. It refuses anything else and
// leaves the checkout where it was when a check fails before the fetch.
func (r repo) receive(ctx context.Context, path, sha string) error {
	if _, err := r.run(ctx, "bundle", "verify", path); err != nil {
		return objErr("bundle does not verify: %v", err)
	}
	list, err := r.run(ctx, "bundle", "list-heads", path)
	if err != nil {
		return objErr("listing bundle heads: %v", err)
	}
	ref := ""
	for _, line := range strings.Split(list, "\n") {
		id, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && id == sha && (name == "HEAD" || strings.HasPrefix(name, "refs/")) {
			ref = name
			break
		}
	}
	if ref == "" {
		return objErr("bundle has no head at the grant's sha %s", sha)
	}
	if _, err := r.run(ctx, "check-ref-format", "--allow-onelevel", ref); err != nil {
		return objErr("bundle head %q is not a valid ref name", ref)
	}
	if _, err := r.run(ctx, "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
		path, "+"+ref+":refs/workspacelink/pushed"); err != nil {
		return objErr("fetching from bundle: %v", err)
	}
	got, err := r.run(ctx, "rev-parse", "--verify", "refs/workspacelink/pushed^{commit}")
	if err != nil {
		return objErr("reading fetched commit: %v", err)
	}
	if strings.TrimSpace(got) != sha {
		return objErr("fetch ended at %s, not the grant's sha %s", strings.TrimSpace(got), sha)
	}
	if _, err := r.run(ctx, "checkout", "--detach", "--force", "--no-recurse-submodules", sha); err != nil {
		return objErr("checking out %s: %v", sha, err)
	}
	return r.clean(ctx)
}

// treeDigest is a SHA-256 over the committed tree at sha: for every entry in
// git's own path order, its mode, path and, for a blob, the SHA-256 of its
// content (a gitlink contributes its commit id). Git object ids are SHA-1, so
// this is the digest the step's evidence carries (pushgate-compute.md 4.6).
func (r repo) treeDigest(ctx context.Context, sha string) (string, error) {
	lsout, err := r.run(ctx, "ls-tree", "-r", "-z", "--full-tree", sha)
	if err != nil {
		return "", err
	}
	cat := r.cmd(ctx, "cat-file", "--batch")
	in, err := cat.StdinPipe()
	if err != nil {
		return "", err
	}
	outp, err := cat.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cat.Start(); err != nil {
		return "", err
	}
	defer func() { _ = in.Close(); _ = cat.Wait() }()
	br := bufio.NewReader(outp)
	total := sha256.New()
	for _, rec := range strings.Split(lsout, "\x00") {
		if rec == "" {
			continue
		}
		meta, p, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 {
			return "", objErr("unparseable ls-tree record %q", rec)
		}
		mode, typ, oid := f[0], f[1], f[2]
		var content string
		switch typ {
		case "blob":
			if content, err = blobDigest(in, br, oid); err != nil {
				return "", err
			}
		case "commit":
			content = "gitlink:" + oid
		default:
			return "", objErr("unexpected %s entry %q in tree", typ, p)
		}
		_, _ = fmt.Fprintf(total, "%s %d:%s %s\n", mode, len(p), p, content)
	}
	return hex.EncodeToString(total.Sum(nil)), nil
}

// TreeDigest is treeDigest for the repository at dir, so the agent can check
// the digest a node acknowledges against its own checkout of the same sha.
func TreeDigest(ctx context.Context, dir, sha string) (string, error) {
	return repo{dir}.treeDigest(ctx, sha)
}

// blobDigest asks an open `cat-file --batch` for oid and hashes the content.
func blobDigest(in io.Writer, br *bufio.Reader, oid string) (string, error) {
	if _, err := io.WriteString(in, oid+"\n"); err != nil {
		return "", err
	}
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	hf := strings.Fields(line)
	if len(hf) != 3 || hf[1] != "blob" {
		return "", objErr("cat-file answered %q for blob %s", strings.TrimSpace(line), oid)
	}
	size, err := strconv.ParseInt(hf[2], 10, 64)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.CopyN(h, br, size); err != nil {
		return "", err
	}
	if _, err := br.Discard(1); err != nil { // the LF after the content
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
