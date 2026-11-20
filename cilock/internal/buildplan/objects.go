// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package buildplan

import (
	"bufio"
	"bytes"
	"crypto/sha1" //nolint:gosec // git's sha1 object format names objects by SHA-1; this verifies them, it is not a security primitive choice
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// objectReader reads raw objects through one git cat-file --batch and
// verifies each against the id it was asked for.
type objectReader struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	out     *bufio.Reader
	newHash func() hash.Hash
	entries int               // tree entries visited by walk so far, against maxTreeEntries
	cached  int               // bytes of tree bodies held in trees, against maxTreeCacheBytes
	pathLen int               // bytes of every joined path so far, against maxTreePathBytes
	trees   map[string][]byte // verified tree bodies by id: a shared subtree is read once
}

func newObjectReader(dir string) (*objectReader, error) {
	format, err := git(dir, "rev-parse", "--show-object-format").Output()
	if err != nil {
		return nil, fmt.Errorf("git rev-parse --show-object-format: %w", err)
	}
	r := &objectReader{}
	switch gitPath(format) {
	case "sha1":
		r.newHash = sha1.New
	case "sha256":
		r.newHash = sha256.New
	default:
		return nil, fmt.Errorf("unknown object format %q", gitPath(format))
	}
	r.cmd = git(dir, "cat-file", "--batch")
	if r.in, err = r.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	stdout, err := r.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	r.out = bufio.NewReader(stdout)
	if err := r.cmd.Start(); err != nil {
		return nil, fmt.Errorf("git cat-file --batch: %w", err)
	}
	return r, nil
}

// close ends the cat-file process without reading what it has left: on an
// error path git may be blocked writing an object nobody will read (a blob
// where a tree was expected), so waiting for it to exit would hang Dirty
// (Codex, #19071). It is killed, then reaped.
func (r *objectReader) close() {
	_ = r.in.Close()
	_ = r.cmd.Process.Kill()
	_ = r.cmd.Wait()
}

// maxObjectSize bounds the size a commit or tree may advertise. Both are read
// whole into memory, and the size comes from the cat-file header, so an
// unchecked value drives the allocation (and size+1 wraps at MaxInt). A var so
// tests can lower it.
var maxObjectSize = 128 << 20

// maxTreeEntries bounds the tree entries one Tree call visits, counting every
// reference a tree makes, so a subtree named twice is paid for twice. Each
// object hashes to its id and fits maxObjectSize, yet two names for one child
// at each of 31 levels expand to over 1e9 entries from 31 objects. Far above a
// real repository (this monorepo has tens of thousands). A var so tests can
// lower it (Codex, #19071).
var maxTreeEntries = 2_000_000

// parseObjectSize reads the size field of a cat-file header.
func parseObjectSize(field string) (int, error) {
	size, err := strconv.Atoi(field)
	if err != nil || size < 0 {
		return 0, fmt.Errorf("bad size %q", field)
	}
	if size > maxObjectSize {
		return 0, fmt.Errorf("size %d exceeds the %d byte limit", size, maxObjectSize)
	}
	return size, nil
}

// read returns the content of object id, which must be of type typ and
// hash, with its "<type> <size>\0" header, to id.
func (r *objectReader) read(id, typ string) ([]byte, error) {
	if _, err := io.WriteString(r.in, id+"\n"); err != nil {
		return nil, err
	}
	header, err := r.out.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("git cat-file %s: %w", id, err)
	}
	f := strings.Fields(header)
	if len(f) != 3 || f[0] != id || f[1] != typ {
		return nil, fmt.Errorf("object %s: want a %s, git returned %q", id, typ, strings.TrimSpace(header))
	}
	size, err := parseObjectSize(f[2])
	if err != nil {
		return nil, fmt.Errorf("object %s: %w", id, err)
	}
	body := make([]byte, size+1) // content and the trailing newline
	if _, err := io.ReadFull(r.out, body); err != nil {
		return nil, fmt.Errorf("object %s: %w", id, err)
	}
	body = body[:size]
	h := r.newHash()
	_, _ = fmt.Fprintf(h, "%s %d\x00", typ, size)
	_, _ = h.Write(body)
	if got := hex.EncodeToString(h.Sum(nil)); got != id {
		return nil, fmt.Errorf("object %s does not hash to its id (content hashes to %s): the object store was altered", id, got)
	}
	return body, nil
}

// maxTreeCacheBytes bounds the tree bodies one Tree call retains. Each body may
// be maxObjectSize (128 MiB) and a walk holds every ancestor's, so 32 nested
// trees would retain 4 GiB while visiting about 32 entries. 256 MiB is far above
// a real repository's distinct trees (a few MiB) and allows two maximal trees.
// A var so tests can lower it (Codex, #19071).
var maxTreeCacheBytes = 256 << 20

// maxTreePath bounds one joined path, as PATH_MAX does on Linux (git cannot
// check out a longer one), which also bounds recursion depth to 2048 levels
// (one-byte names) and the prefixes the recursion holds to depth*maxTreePath.
// maxTreePathBytes bounds the sum over every entry, so 2M entries of
// near-maximal paths cannot retain gigabytes. Real repositories need a few
// MiB. Vars so tests can lower them (Codex, #19071).
var (
	maxTreePath      = 4096
	maxTreePathBytes = 128 << 20
)

// join returns prefix/name and counts its bytes, refusing a path past either bound.
func (r *objectReader) join(prefix string, name []byte) (string, error) {
	n := len(name)
	if prefix != "" {
		n += len(prefix) + 1
	}
	if n > maxTreePath {
		return "", fmt.Errorf("tree path %.40q... is longer than %d bytes: refusing a tree git cannot check out", prefix, maxTreePath)
	}
	if r.pathLen += n; r.pathLen > maxTreePathBytes {
		return "", fmt.Errorf("tree paths total more than %d bytes: refusing a tree that fans out", maxTreePathBytes)
	}
	if prefix == "" {
		return string(name), nil
	}
	return prefix + "/" + string(name), nil
}

// spend counts one tree entry against maxTreeEntries.
func (r *objectReader) spend(id string) error {
	if r.entries++; r.entries > maxTreeEntries {
		return fmt.Errorf("tree %s: more than %d entries once shared subtrees are expanded: refusing a tree that fans out", id, maxTreeEntries)
	}
	return nil
}

// tree returns verified tree id, reading it once however many names point at it.
func (r *objectReader) tree(id string) ([]byte, error) {
	if body, ok := r.trees[id]; ok {
		return body, nil
	}
	body, err := r.read(id, "tree")
	if err != nil {
		return nil, err
	}
	if r.cached += len(body); r.cached > maxTreeCacheBytes {
		return nil, fmt.Errorf("tree %s: tree bodies held for this walk exceed %d bytes: refusing a tree of large nested trees", id, maxTreeCacheBytes)
	}
	if r.trees == nil {
		r.trees = map[string][]byte{}
	}
	r.trees[id] = body
	return body, nil
}

// walk appends the files of verified tree id, under prefix, to out: blobs,
// symlinks and gitlinks, recursing into subtrees.
func (r *objectReader) walk(id, prefix string, out *[]TreeFile) error {
	body, err := r.tree(id)
	if err != nil {
		return err
	}
	idLen := r.newHash().Size()
	for len(body) > 0 {
		// <mode> SP <name> NUL <raw id>
		mode, rest, ok := bytes.Cut(body, []byte{' '})
		if !ok {
			return fmt.Errorf("tree %s: malformed entry", id)
		}
		name, rest, ok := bytes.Cut(rest, []byte{0})
		if !ok || len(rest) < idLen {
			return fmt.Errorf("tree %s: malformed entry", id)
		}
		child := hex.EncodeToString(rest[:idLen])
		body = rest[idLen:]
		if err := r.spend(id); err != nil {
			return err
		}
		if !validEntryName(name) {
			return fmt.Errorf("tree %s: entry name %q is not a path component git can check out", id, name)
		}
		p, err := r.join(prefix, name)
		if err != nil {
			return err
		}
		switch m := string(mode); m {
		case "40000":
			if err := r.walk(child, p, out); err != nil {
				return err
			}
		case "100644", "100755", "120000", "160000":
			// A submodule's gitlink (160000) pins the commit its files come
			// from: a bump must move the digest of every target that covers
			// it. The mode is hashed too, so a file that becomes a symlink or
			// executable moves it.
			*out = append(*out, TreeFile{Path: p, Mode: m, Blob: child})
		default:
			// Git writes only the modes above and 40000. Any other spelling
			// (120777, 100664, 040000) is a hashed tree git would flag, and
			// entryDirty would compare it as a regular file, so a symlink
			// replaced by a file holding its target would read clean.
			return fmt.Errorf("tree %s: entry %q has mode %q, which git never writes", id, name, m)
		}
	}
	return nil
}

// validEntryName reports whether name is one path component git would
// check out: not empty, ".", ".." or any spelling of ".git", and holding no
// "/". A hashed tree can carry any bytes; "/x" or ".." would walk Dirty
// outside the checkout or forever (Codex, #19071).
func validEntryName(name []byte) bool {
	n := string(name)
	return n != "" && n != "." && n != ".." && !strings.EqualFold(n, ".git") && !strings.Contains(n, "/")
}
