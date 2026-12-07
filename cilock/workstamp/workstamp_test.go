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

package workstamp

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidKeyAcceptsTheDeclarationGrammar(t *testing.T) {
	for _, k := range []string{"none", "ENG-123", "PROJ2-7", "#42", "testifysec/judge#25176", "task:7f3c9e2a"} {
		require.NoError(t, ValidKey(k), k)
	}
}

func TestValidKeyRefusesAnythingThatCouldBreakATrailer(t *testing.T) {
	for _, k := range []string{
		"", " ENG-1", "ENG-1 ", "eng-1", "ENG-", "#", "#x", "a/b#", "task:", "task:UPPER",
		"ENG-1\nSigned-off-by: someone", "ENG-1\r", "none\n", "x/y#1\x00", "Work: ENG-1",
	} {
		require.Error(t, ValidKey(k), "%q", k)
	}
}

func TestDeclareShowClearRoundTrip(t *testing.T) {
	gitDir := t.TempDir()
	got, err := Declared(gitDir)
	require.NoError(t, err)
	require.Equal(t, "", got, "nothing declared yet")

	require.NoError(t, Declare(gitDir, "ENG-123"))
	got, err = Declared(gitDir)
	require.NoError(t, err)
	require.Equal(t, "ENG-123", got)

	require.NoError(t, Declare(gitDir, "none"))
	got, err = Declared(gitDir)
	require.NoError(t, err)
	require.Equal(t, "none", got, "none is a declaration, distinct from no declaration")

	require.NoError(t, Clear(gitDir))
	got, err = Declared(gitDir)
	require.NoError(t, err)
	require.Equal(t, "", got)
	require.NoError(t, Clear(gitDir), "clearing twice is not an error")
}

func TestDeclareRefusesAnInvalidKeyAndWritesNothing(t *testing.T) {
	gitDir := t.TempDir()
	require.Error(t, Declare(gitDir, "ENG-1\nEvil: yes"))
	_, err := os.Stat(filepath.Join(gitDir, DeclarationPath))
	require.True(t, os.IsNotExist(err))
}

func TestDeclaredRefusesATamperedFile(t *testing.T) {
	gitDir := t.TempDir()
	p := filepath.Join(gitDir, DeclarationPath)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
	require.NoError(t, os.WriteFile(p, []byte("ENG-1\nSigned-off-by: x\n"), 0o600))
	_, err := Declared(gitDir)
	require.Error(t, err)
}

func TestDeclareRefusesToWriteThroughASymlink(t *testing.T) {
	gitDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.MkdirAll(filepath.Join(gitDir, "cilock"), 0o750))
	require.NoError(t, os.Symlink(outside, filepath.Join(gitDir, DeclarationPath)))
	require.Error(t, Declare(gitDir, "ENG-1"))
	_, err := os.Stat(outside)
	require.True(t, os.IsNotExist(err), "nothing written through the link")
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

func stampFile(t *testing.T, msg string, trailers ...Trailer) string {
	t.Helper()
	// The developer's own git config (a comment char, a trailer rule) must not
	// change what these tests see.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	p := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	require.NoError(t, os.WriteFile(p, []byte(msg), 0o600))
	require.NoError(t, Stamp(context.Background(), p, trailers, Message{}))
	out, err := os.ReadFile(p)
	require.NoError(t, err)
	return string(out)
}

func TestStampAddsTheWorkTrailer(t *testing.T) {
	requireGit(t)
	got := stampFile(t, "fix: x\n\nbody\n", Trailer{Key: KeyWork, Value: "ENG-1"})
	require.Equal(t, "fix: x\n\nbody\n\nWork: ENG-1\n", got)
}

func TestStampNeverReplacesAnExistingTrailer(t *testing.T) {
	requireGit(t)
	// A rebased or amended commit keeps the stamp it was made with; the key
	// match is case-insensitive, as git's is.
	for _, msg := range []string{"fix: x\n\nWork: ENG-9\n", "fix: x\n\nwork: ENG-9\n"} {
		got := stampFile(t, msg, Trailer{Key: KeyWork, Value: "ENG-1"})
		require.Equal(t, msg, got)
	}
}

func TestStampJoinsAnExistingTrailerBlock(t *testing.T) {
	requireGit(t)
	got := stampFile(t, "fix: x\n\nSigned-off-by: a <a@b>\n", Trailer{Key: KeyWork, Value: "#42"})
	require.Equal(t, "fix: x\n\nSigned-off-by: a <a@b>\nWork: #42\n", got)
}

func TestStampWithNoTrailersLeavesTheMessageAlone(t *testing.T) {
	requireGit(t)
	msg := "fix: x\n\nbody"
	require.Equal(t, msg, stampFile(t, msg))
}

func TestStampRefusesAnInvalidValue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	require.NoError(t, os.WriteFile(p, []byte("fix: x\n"), 0o600))
	require.Error(t, Stamp(context.Background(), p, []Trailer{{Key: KeyWork, Value: "ENG-1\nEvil: yes"}}, Message{}))
	out, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "fix: x\n", string(out))
}

func TestStampPutsWorkInTheFinalTrailerBlockPastAMarkdownRule(t *testing.T) {
	requireGit(t)
	got := stampFile(t, "docs: x\n\nintro\n---\nmore text\n", Trailer{Key: KeyWork, Value: "ENG-1"})
	require.Equal(t, "docs: x\n\nintro\n---\nmore text\n\nWork: ENG-1\n", got)
}

func TestStampAddsEvenWhenConfigSaysIfMissingDoNothing(t *testing.T) {
	requireGit(t)
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	require.NoError(t, os.WriteFile(cfg, []byte("[trailer]\n\tifMissing = doNothing\n"), 0o600))
	p := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	require.NoError(t, os.WriteFile(p, []byte("fix: x\n"), 0o600))
	t.Setenv("GIT_CONFIG_GLOBAL", cfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	require.NoError(t, Stamp(context.Background(), p, []Trailer{{Key: KeyWork, Value: "ENG-1"}}, Message{}))
	out, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "fix: x\n\nWork: ENG-1\n", string(out))
}

func TestDeclareAndClearRefuseALinkedDirectory(t *testing.T) {
	gitDir := t.TempDir()
	outside := t.TempDir()
	victim := filepath.Join(outside, "work")
	require.NoError(t, os.WriteFile(victim, []byte("keep\n"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(gitDir, "cilock")))
	require.Error(t, Declare(gitDir, "ENG-1"))
	require.Error(t, Clear(gitDir))
	b, err := os.ReadFile(victim)
	require.NoError(t, err)
	require.Equal(t, "keep\n", string(b))
}

func TestStampLeavesAnEmptyMessageEmptySoGitStillAborts(t *testing.T) {
	requireGit(t)
	for _, msg := range []string{"", "\n\n", " \n\t\n", "\nSigned-off-by: a <a@b>\n"} {
		require.Equal(t, msg, stampFile(t, msg, Trailer{Key: KeyWork, Value: "ENG-1"}), "%q", msg)
	}
}

func TestStampSeesAnExistingTrailerWhateverTheConfiguredSeparators(t *testing.T) {
	requireGit(t)
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	require.NoError(t, os.WriteFile(cfg, []byte("[trailer]\n\tseparators = \"=\"\n"), 0o600))
	p := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	msg := "fix: x\n\nWork: ENG-9\n"
	require.NoError(t, os.WriteFile(p, []byte(msg), 0o600))
	t.Setenv("GIT_CONFIG_GLOBAL", cfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	require.NoError(t, Stamp(context.Background(), p, []Trailer{{Key: KeyWork, Value: "ENG-1"}}, Message{}))
	out, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, msg, string(out))
}

// A message with real content keeps its "#" lines and is stamped.
func TestStampKeepsAHashSubject(t *testing.T) {
	requireGit(t)
	got := stampFile(t, "#42 Fix login\n\nThe session expired early.\n", Trailer{Key: KeyWork, Value: "ENG-1"})
	require.Equal(t, "#42 Fix login\n\nThe session expired early.\n\nWork: ENG-1\n", got)
}

func TestStampPinsTheKeyAgainstAConfiguredAlias(t *testing.T) {
	requireGit(t)
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	require.NoError(t, os.WriteFile(cfg, []byte("[trailer \"work\"]\n\tkey = Work-Item\n"), 0o600))
	p := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	require.NoError(t, os.WriteFile(p, []byte("fix: x\n"), 0o600))
	t.Setenv("GIT_CONFIG_GLOBAL", cfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	require.NoError(t, Stamp(context.Background(), p, []Trailer{{Key: KeyWork, Value: "ENG-1"}}, Message{}))
	out, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "fix: x\n\nWork: ENG-1\n", string(out))
}

// A real commit through a prepare-commit-msg hook that stamps: an empty
// message with only a sign-off still aborts, and a real message is stamped.
func TestRealCommitThroughTheHook(t *testing.T) {
	requireGit(t)
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	self, err := os.Executable()
	require.NoError(t, err)
	repo := t.TempDir()
	git := func(args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		// No GIT_DIR, GIT_INDEX_FILE or GIT_WORK_TREE from an enclosing hook
		// may point these commands at another repository.
		cmd.Env = configFreeEnv()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	_, err = git("init", "-q")
	require.NoError(t, err)
	hook := "#!/bin/sh\n" + hookEnv + "=1 exec '" + self + "' \"$1\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(repo, ".git", "hooks", "prepare-commit-msg"), []byte(hook), 0o755)) // #nosec G306 -- a test hook must be executable
	require.NoError(t, os.WriteFile(filepath.Join(repo, "a"), []byte("a\n"), 0o600))
	_, err = git("add", "a")
	require.NoError(t, err)

	empty := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	out, err := git("commit", "-q", "-s", "-F", empty)
	require.Error(t, err, "a sign-off-only message must still abort: %s", out)
	_, err = git("rev-parse", "--verify", "-q", "HEAD")
	require.Error(t, err, "no commit was made")

	_, err = git("commit", "-q", "-s", "-m", "fix: real")
	require.NoError(t, err)
	msg, err := git("log", "-1", "--format=%B")
	require.NoError(t, err)
	require.Equal(t, "fix: real\n\nSigned-off-by: t <t@example.com>\nWork: ENG-7\n\n", msg)

	// A subject paragraph with a "#42" line stays whole, and git reads the stamp.
	require.NoError(t, os.WriteFile(filepath.Join(repo, "a"), []byte("b\n"), 0o600))
	_, err = git("commit", "-q", "-a", "-m", "Fix login\n#42")
	require.NoError(t, err)
	got, err := git("log", "-1", "--format=%s|%(trailers:key=Work,valueonly,separator=)")
	require.NoError(t, err)
	require.Equal(t, "Fix login #42|ENG-7\n", got)
}

func TestStampLeavesACommentOnlyMessageAlone(t *testing.T) {
	requireGit(t)
	for _, c := range []struct{ msg, char string }{
		{"; only a comment\n", ";"},
		{"# only a comment\n\n# Please enter\n", "#"},
	} {
		p := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
		require.NoError(t, os.WriteFile(p, []byte(c.msg), 0o600))
		require.NoError(t, Stamp(context.Background(), p, []Trailer{{Key: KeyWork, Value: "ENG-1"}}, Message{CommentChar: c.char}))
		out, err := os.ReadFile(p)
		require.NoError(t, err)
		require.Equal(t, c.msg, string(out))
	}
}

// The author's own lines are never rewritten, even ones git reads as
// trailers; the stamp joins that block.
func TestStampNeverRewritesTheAuthorsLines(t *testing.T) {
	requireGit(t)
	// Whether a lone URL line is a trailer ("https" key, ":" separator) is
	// git's call and differs between git releases: 2.56 says no, the git on
	// some macOS mint workers says yes (#25266). Either way the author's
	// bytes stay and the stamp goes where that git will read it, so the
	// expectation follows the answer of the git that Stamp itself asks.
	url := "fix: link\n\nhttps://example.org/issues/42\n"
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	have, err := trailerKeys(context.Background(), []byte(url), Message{CommentChar: "#"})
	require.NoError(t, err)
	urlWant := url + "\nWork: ENG-1\n"
	if have["https"] {
		urlWant = url + "Work: ENG-1\n"
	}
	for _, c := range []struct{ msg, want string }{
		{url, urlWant},
		{"fix: x\n\nsee:   spacing kept\nSigned-off-by: a <a@b>\n", "fix: x\n\nsee:   spacing kept\nSigned-off-by: a <a@b>\nWork: ENG-1\n"},
	} {
		got := stampFile(t, c.msg, Trailer{Key: KeyWork, Value: "ENG-1"})
		require.Equal(t, c.want, got, "%q", c.msg)
		stamped, err := trailerKeys(context.Background(), []byte(got), Message{CommentChar: "#"})
		require.NoError(t, err)
		require.True(t, stamped["work"], "git does not read the stamp as a trailer in %q", got)
	}
}

func TestStampKeepsTrailingBytesAndJoinsTheBlock(t *testing.T) {
	requireGit(t)
	for _, c := range []struct{ msg, want string }{
		{"fix: x\n\nSigned-off-by: a <a@b>\n\n\n", "fix: x\n\nSigned-off-by: a <a@b>\nWork: ENG-1\n\n\n"},
		{"fix: x  \n\nbody  \n  \n", "fix: x  \n\nbody  \n\nWork: ENG-1\n  \n"},
		{"fix: x", "fix: x\n\nWork: ENG-1\n"},
	} {
		require.Equal(t, c.want, stampFile(t, c.msg, Trailer{Key: KeyWork, Value: "ENG-1"}), "%q", c.msg)
	}
}

func TestStampHonoursAMultiCharacterCommentString(t *testing.T) {
	requireGit(t)
	p := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	require.NoError(t, os.WriteFile(p, []byte("// scratch\n"), 0o600))
	require.NoError(t, Stamp(context.Background(), p, []Trailer{{Key: KeyWork, Value: "ENG-1"}}, Message{CommentChar: "//"}))
	out, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "// scratch\n", string(out), "a comment-only message is never stamped")
}

func TestStampLeavesTheMessageWholeWhenTheWriteFails(t *testing.T) {
	requireGit(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "COMMIT_EDITMSG")
	require.NoError(t, os.WriteFile(p, []byte("fix: x\n"), 0o600))
	require.NoError(t, os.Chmod(dir, 0o500)) // no temporary file can be created beside it
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if f, err := os.CreateTemp(dir, "probe-*"); err == nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		t.Skip("this process can still write into a read-only directory")
	}
	require.Error(t, Stamp(context.Background(), p, []Trailer{{Key: KeyWork, Value: "ENG-1"}}, Message{}))
	out, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "fix: x\n", string(out))
}

// A trailing comment block stays after the stamp, so the stamp joins the
// trailer block git recognized; checked on a real commit's trailers too.
func TestStampJoinsTheBlockAboveATrailingComment(t *testing.T) {
	requireGit(t)
	msg := "fix: x\n\nSigned-off-by: A <a@example.com>\n\n# note\n"
	got := stampFile(t, msg, Trailer{Key: KeyWork, Value: "ENG-1"})
	require.Equal(t, "fix: x\n\nSigned-off-by: A <a@example.com>\nWork: ENG-1\n\n# note\n", got)
	keys, err := trailerKeys(context.Background(), []byte(got), Message{CommentChar: "#"})
	require.NoError(t, err)
	require.True(t, keys["signed-off-by"] && keys["work"], "git sees both trailers: %v", keys)
}

// A paragraph is never split: a subject with a "#42" line under it stays
// whole, and git still finds the stamp.
func TestStampNeverSplitsAParagraph(t *testing.T) {
	requireGit(t)
	got := stampFile(t, "Fix login\n#42\n", Trailer{Key: KeyWork, Value: "ENG-1"})
	require.Equal(t, "Fix login\n#42\n\nWork: ENG-1\n", got)
	keys, err := trailerKeys(context.Background(), []byte(got), Message{CommentChar: "#"})
	require.NoError(t, err)
	require.True(t, keys["work"])
}

// A message saved from a verbose commit keeps git's scissors line and the
// diff under it; the stamp goes above the scissors, where git keeps it.
func TestStampKeepsTheTrailerAboveTheVerboseScissors(t *testing.T) {
	requireGit(t)
	msg := "fix: x\n\n# Please enter\n# ------------------------ >8 ------------------------\n# Do not modify\ndiff --git a/x b/x\n+added line\n"
	got := stampFile(t, msg, Trailer{Key: KeyWork, Value: "ENG-1"})
	require.Equal(t, "fix: x\n\nWork: ENG-1\n\n# Please enter\n# ------------------------ >8 ------------------------\n# Do not modify\ndiff --git a/x b/x\n+added line\n", got)
}

func TestStampWritesOneStampPerKey(t *testing.T) {
	requireGit(t)
	got := stampFile(t, "fix: x\n", Trailer{Key: KeyWork, Value: "ENG-1"}, Trailer{Key: KeyWork, Value: "ENG-2"})
	require.Equal(t, "fix: x\n\nWork: ENG-1\n", got)
}
