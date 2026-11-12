// jade:ring local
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

package gitchanges

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// repo is a throwaway git repository driven with the real git binary, the
// oracle every test compares against.
type repo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	r := &repo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "-b", "main", ".")
	r.git("config", "user.name", "t")
	r.git("config", "user.email", "t@example.com")
	r.git("config", "commit.gpgsign", "false")
	return r
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_DATE=2026-11-11T12:00:00Z", "GIT_COMMITTER_DATE=2026-11-11T12:00:00Z")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, errb.String())
	}
	return out.String()
}

// write sets files (a nil value deletes) and commits them all.
func (r *repo) commit(msg string, files map[string]*string) string {
	r.t.Helper()
	for p, c := range files {
		full := filepath.Join(r.dir, p)
		if c == nil {
			_ = os.RemoveAll(full)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			r.t.Fatal(err)
		}
		_ = os.RemoveAll(full)
		if err := os.WriteFile(full, []byte(*c), 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", msg)
	return strings.TrimSpace(r.git("rev-parse", "HEAD"))
}

func s(v string) *string { return &v }

func (r *repo) tree(rev string) OID {
	r.t.Helper()
	id, err := ParseOID(strings.TrimSpace(r.git("rev-parse", rev+"^{tree}")))
	if err != nil {
		r.t.Fatal(err)
	}
	return id
}

// Tree implements TreeReader with git cat-file.
func (r *repo) Tree(id OID) ([]byte, error) {
	cmd := exec.Command("git", "cat-file", "tree", id.String())
	cmd.Dir = r.dir
	return cmd.Output()
}

// oracle is `git diff-tree -r --no-renames --name-status`, as "S path" lines.
func (r *repo) oracle(a, b string) []string {
	r.t.Helper()
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(r.git("diff-tree", "-r", "--no-renames", "--name-status", a, b)), "\n") {
		if l != "" {
			out = append(out, strings.Replace(l, "\t", " ", 1))
		}
	}
	sort.Strings(out)
	return out
}

// plain turns a Walk answer back into add and delete lines, undoing the
// rename pairing git was told not to do.
func plain(cs []Change) []string {
	var out []string
	for _, c := range cs {
		if c.Status == "R" {
			out = append(out, "D "+c.OldPath, "A "+c.Path)
		} else {
			out = append(out, c.Status+" "+c.Path)
		}
	}
	sort.Strings(out)
	return out
}

// memTrees is an in-memory TreeReader for trees git would not make.
type memTrees map[OID][]byte

func (m memTrees) Tree(id OID) ([]byte, error) {
	if b, ok := m[id]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("no tree %s", id)
}

func (m memTrees) add(t *testing.T, raw []byte) OID {
	t.Helper()
	id, err := HashTree(raw)
	if err != nil {
		t.Fatal(err)
	}
	m[id] = raw
	return id
}

func heads(t *testing.T, src TreeReader, b *Built) *HeadTrees {
	t.Helper()
	raws := make([][]byte, 0, len(b.HeadTrees))
	for _, id := range b.HeadTrees {
		raw, err := src.Tree(id)
		if err != nil {
			t.Fatal(err)
		}
		raws = append(raws, raw)
	}
	h, err := LoadHeadTrees(raws)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func wantReason(t *testing.T, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want %s, got a complete answer", reason)
	}
	if got, detail := Reason(err); got != reason {
		t.Fatalf("want %s, got %s (%s)", reason, got, detail)
	}
}

func rawEntry(mode, name string, id OID) []byte {
	return append([]byte(mode+" "+name+"\x00"), id[:]...)
}
