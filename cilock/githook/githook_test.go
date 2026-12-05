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

package githook

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInstallWritesAnExecutableHookAndIsIdempotent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hooks")
	act, err := Install(dir)
	require.NoError(t, err)
	require.Equal(t, ActionWrote, act)
	p := filepath.Join(dir, HookName)
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, Script, string(b))
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(p)
		require.NoError(t, err)
		require.NotZero(t, fi.Mode()&0o100, "the hook must be executable")
	}

	act, err = Install(dir)
	require.NoError(t, err)
	require.Equal(t, ActionUnchanged, act)
}

func TestInstallRefusesAHookItDidNotWrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, HookName)
	theirs := "#!/bin/sh\nnpx husky-run prepare-commit-msg \"$@\"\n"
	require.NoError(t, os.WriteFile(p, []byte(theirs), 0o755))
	_, err := Install(dir)
	var conflict *ConflictError
	require.True(t, errors.As(err, &conflict))
	require.Contains(t, err.Error(), ChainLine, "the refusal names the one line to add")
	b, _ := os.ReadFile(p)
	require.Equal(t, theirs, string(b), "their hook is untouched")
}

func TestInstallAcceptsAForeignHookThatAlreadyCallsStamp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, HookName)
	theirs := "#!/bin/sh\nnpx husky-run prepare-commit-msg \"$@\"\n" + ChainLine + "\n"
	require.NoError(t, os.WriteFile(p, []byte(theirs), 0o755))
	act, err := Install(dir)
	require.NoError(t, err)
	require.Equal(t, ActionChained, act)
	b, _ := os.ReadFile(p)
	require.Equal(t, theirs, string(b))
}

func TestInstallRefusesASymlinkedHook(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.Symlink(target, filepath.Join(dir, HookName)))
	_, err := Install(dir)
	require.Error(t, err)
	_, err = os.Stat(target)
	require.True(t, os.IsNotExist(err))
}

func TestUninstallRemovesOnlyItsOwnHook(t *testing.T) {
	dir := t.TempDir()
	_, err := Install(dir)
	require.NoError(t, err)
	act, err := Uninstall(dir)
	require.NoError(t, err)
	require.Equal(t, ActionRemoved, act)
	_, err = os.Stat(filepath.Join(dir, HookName))
	require.True(t, os.IsNotExist(err))

	act, err = Uninstall(dir)
	require.NoError(t, err)
	require.Equal(t, ActionUnchanged, act, "nothing to remove")

	p := filepath.Join(dir, HookName)
	require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\necho mine\n"), 0o755))
	act, err = Uninstall(dir)
	require.NoError(t, err)
	require.Equal(t, ActionKept, act)
	_, err = os.Stat(p)
	require.NoError(t, err, "a hook cilock did not write is never removed")
}

// The installed hook must never stop a commit, even when cilock is missing
// or fails, and must pass git's arguments through.
func TestScriptNeverFailsTheCommit(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh")
	}
	dir := t.TempDir()
	_, err = Install(dir)
	require.NoError(t, err)
	hook := filepath.Join(dir, HookName)

	bin := t.TempDir()
	run := func(path string) (string, error) {
		cmd := exec.Command(sh, hook, "MSG", "message")
		cmd.Env = []string{"PATH=" + path}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// No cilock on PATH at all.
	_, err = run(bin)
	require.NoError(t, err)

	// A cilock that fails.
	fake := filepath.Join(bin, "cilock")
	require.NoError(t, os.WriteFile(fake, []byte("#!"+sh+"\necho \"args: $*\"\nexit 3\n"), 0o755))
	out, err := run(bin + string(os.PathListSeparator) + filepath.Dir(sh))
	require.NoError(t, err)
	require.True(t, strings.Contains(out, "args: git stamp MSG message"), out)
}
