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

package gitobject

import (
	"bytes"
	"context"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// git runs the git binary in dir with no user or system config.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func put(t *testing.T, path string, data []byte) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, data, 0o644))
}

// repo commits: a/b/doc.md (regular), a/link.md (symlink), a/file (a file
// where a test asks for a directory), sub (a submodule) and big.md.
func repo(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	put(t, filepath.Join(dir, "a/b/doc.md"), []byte("hello\n"))
	put(t, filepath.Join(dir, "a/file"), []byte("x\n"))
	put(t, filepath.Join(dir, "big.md"), bytes.Repeat([]byte("z"), 100))
	require.NoError(t, os.Symlink("b/doc.md", filepath.Join(dir, "a/link.md")))
	require.NoError(t, os.Symlink("a", filepath.Join(dir, "linkdir")))
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "one")
	head := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+head+",sub")
	git(t, dir, "commit", "-q", "-m", "sub")
	return dir, git(t, dir, "rev-parse", "HEAD")
}

func TestBlobAtPathReturnsTheCommittedBytesAndGitsID(t *testing.T) {
	dir, commit := repo(t)
	oid, data, err := BlobAtPath(context.Background(), CLI{Dir: dir}, commit, "a/b/doc.md", 1<<20)
	require.NoError(t, err)
	require.Equal(t, []byte("hello\n"), data)
	require.Equal(t, git(t, dir, "rev-parse", "HEAD:a/b/doc.md"), oid)
	require.Equal(t, oid, ObjectID("blob", data))
}

func TestBlobAtPathRefusesWhatIsNotARegularFile(t *testing.T) {
	dir, commit := repo(t)
	for path, want := range map[string]PathKind{
		"a/link.md":        PathSymlink,
		"linkdir/b/doc.md": PathSymlink, // a symlink as a parent directory
		"sub":              PathSubmodule,
		"sub/x.md":         PathSubmodule,
		"a/b":              PathNotRegular,
		"a/missing.md":     PathAbsent,
		"a/file/doc.md":    PathAbsent, // a file where a directory is needed
		"A/b/doc.md":       PathAbsent, // names match exactly, whatever the filesystem
	} {
		_, _, err := BlobAtPath(context.Background(), CLI{Dir: dir}, commit, path, 1<<20)
		var pe *PathError
		require.ErrorAs(t, err, &pe, path)
		require.Equal(t, want, pe.Kind, path)
	}
}

func TestBlobAtPathRefusesABlobOverTheLimit(t *testing.T) {
	dir, commit := repo(t)
	_, _, err := BlobAtPath(context.Background(), CLI{Dir: dir}, commit, "big.md", 99)
	require.ErrorIs(t, err, ErrTooLarge)
	_, data, err := BlobAtPath(context.Background(), CLI{Dir: dir}, commit, "big.md", 100)
	require.NoError(t, err)
	require.Len(t, data, 100)
}

// A limit of math.MaxInt64 means "no practical limit". limit+1 must not
// overflow into a reader that reads nothing, and a blob larger than the pipe
// buffer must not leave git blocked on an unread stdout.
func TestReadObjectAtTheLargestLimitReadsTheWholeBlob(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	big := bytes.Repeat([]byte("y"), 256<<10)
	put(t, filepath.Join(dir, "big.md"), big)
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "one")
	commit := git(t, dir, "rev-parse", "HEAD")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	oid, data, err := BlobAtPath(ctx, CLI{Dir: dir}, commit, "big.md", math.MaxInt64)
	require.NoError(t, err)
	require.Equal(t, big, data)
	require.Equal(t, git(t, dir, "rev-parse", "HEAD:big.md"), oid)
}

func TestReadObjectRefusesANegativeLimitBeforeStartingGit(t *testing.T) {
	_, err := CLI{Dir: t.TempDir()}.ReadObject(context.Background(), "blob", strings.Repeat("0", 40), -1)
	require.ErrorIs(t, err, ErrTooLarge)
}

// lying serves real objects except one kind, which it replaces.
type lying struct {
	CLI
	kind string
}

func (l lying) ReadObject(ctx context.Context, kind, oid string, limit int64) ([]byte, error) {
	if kind == l.kind {
		return []byte("forged\n"), nil
	}
	return l.CLI.ReadObject(ctx, kind, oid, limit)
}

func TestBlobAtPathRefusesObjectsWhoseBytesDoNotHashToTheirID(t *testing.T) {
	dir, commit := repo(t)
	for _, kind := range []string{"blob", "tree", "commit"} {
		_, _, err := BlobAtPath(context.Background(), lying{CLI: CLI{Dir: dir}, kind: kind}, commit, "a/b/doc.md", 1<<20)
		require.ErrorIs(t, err, ErrMismatch, kind)
	}
	_, _, err := BlobAtPath(context.Background(), CLI{Dir: dir}, strings.ToUpper(commit), "a/b/doc.md", 1<<20)
	require.ErrorIs(t, err, ErrMismatch, "an id that is not lowercase hex")
}

func TestResolveCommit(t *testing.T) {
	dir, commit := repo(t)
	got, err := CLI{Dir: dir}.ResolveCommit(context.Background(), commit[:10])
	require.NoError(t, err)
	require.Equal(t, commit, got)
	for _, rev := range []string{"", "-h", "--output=/tmp/x", "HEAD extra", "HEAD\n", "no-such-branch", "HEAD:a/b/doc.md"} {
		_, err := CLI{Dir: dir}.ResolveCommit(context.Background(), rev)
		require.ErrorIs(t, err, ErrBadRevision, rev)
	}
}

func TestConfigValueTellsAbsentFromFailure(t *testing.T) {
	dir, _ := repo(t)
	v, err := CLI{Dir: dir}.ConfigValue(context.Background(), "remote.origin.url")
	require.NoError(t, err)
	require.Empty(t, v)
	git(t, dir, "remote", "add", "origin", "https://example.com/r.git")
	v, err = CLI{Dir: dir}.ConfigValue(context.Background(), "remote.origin.url")
	require.NoError(t, err)
	require.Equal(t, "https://example.com/r.git", v)
	_, err = CLI{Dir: filepath.Join(dir, "no-such-dir")}.ConfigValue(context.Background(), "remote.origin.url")
	require.Error(t, err, "a git that cannot run is not an absent key")
}

func TestObjectIDMatchesGitHashObject(t *testing.T) {
	dir := t.TempDir()
	for _, data := range [][]byte{{}, []byte("x"), {0xff, 0x00, '\n'}} {
		put(t, filepath.Join(dir, "f"), data)
		require.Equal(t, git(t, dir, "hash-object", "f"), ObjectID("blob", data))
	}
}
