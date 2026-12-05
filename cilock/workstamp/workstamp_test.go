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
	require.NoError(t, Stamp(context.Background(), p, trailers))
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

func TestStampKeepsTheTrailerAboveTheVerboseScissors(t *testing.T) {
	requireGit(t)
	msg := "fix: x\n\n# Please enter\n# ------------------------ >8 ------------------------\n# Do not modify\ndiff --git a/x b/x\n"
	got := stampFile(t, msg, Trailer{Key: KeyWork, Value: "ENG-1"})
	require.Equal(t, "fix: x\n\nWork: ENG-1\n\n# Please enter\n# ------------------------ >8 ------------------------\n# Do not modify\ndiff --git a/x b/x\n", got)
}

func TestStampWithNoTrailersLeavesTheMessageAlone(t *testing.T) {
	requireGit(t)
	msg := "fix: x\n\nbody"
	require.Equal(t, msg, stampFile(t, msg))
}

func TestStampRefusesAnInvalidValue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	require.NoError(t, os.WriteFile(p, []byte("fix: x\n"), 0o600))
	require.Error(t, Stamp(context.Background(), p, []Trailer{{Key: KeyWork, Value: "ENG-1\nEvil: yes"}}))
	out, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "fix: x\n", string(out))
}
