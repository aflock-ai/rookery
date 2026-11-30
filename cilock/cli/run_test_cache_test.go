// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/require"
)

func TestValidateTestCache(t *testing.T) {
	cmd := []string{"go", "test"}
	require.NoError(t, validateTestCache(options.RunOptions{}, cmd), "off is the default")
	require.NoError(t, validateTestCache(options.RunOptions{TestCache: "shadow", StepName: "unit"}, cmd))
	for name, c := range map[string]struct {
		ro   options.RunOptions
		args []string
		want string
	}{
		"reuse is not implemented": {options.RunOptions{TestCache: "on", StepName: "unit"}, cmd, "only \"shadow\" exists"},
		"a step is required":       {options.RunOptions{TestCache: "shadow"}, cmd, "needs --step"},
		"a command is required":    {options.RunOptions{TestCache: "shadow", StepName: "unit"}, nil, "needs a command"},
		"no tracer":                {options.RunOptions{TestCache: "shadow", StepName: "unit", Tracing: true}, cmd, "--trace"},
	} {
		t.Run(name, func(t *testing.T) {
			err := validateTestCache(c.ro, c.args)
			require.Error(t, err)
			require.Contains(t, err.Error(), c.want)
		})
	}
}

func TestTestCacheEnvAddsToTheDefaults(t *testing.T) {
	t.Setenv("TZ", "UTC")
	t.Setenv("EXTRA", "1")
	t.Setenv("SIGSTORE_ID_TOKEN", "secret-token")
	spec, err := testCacheSpec(options.RunOptions{WorkingDir: t.TempDir(), StepName: "unit", TestCacheEnv: []string{"EXTRA"}}, []string{"true"})
	require.NoError(t, err)
	require.Contains(t, spec.Env, "TZ", "a named variable must not replace the defaults")
	require.Contains(t, spec.Env, "EXTRA")
	require.NotContains(t, spec.Env, "SIGSTORE_ID_TOKEN", "only the allowlist enters the key")
}

// A shadow that cannot find a cache directory must not turn a passing step red.
func TestTestCacheDirErrorIsNotFatalToTheCommand(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	_, _, err := beginTestCache(options.RunOptions{WorkingDir: t.TempDir(), StepName: "unit"}, []string{"true"})
	require.Error(t, err, "setup reports the problem; runRunWith turns it into a warning")
	ro := options.RunOptions{TestCache: "shadow", StepName: "unit", WorkingDir: t.TempDir()}
	require.NoError(t, validateTestCache(ro, []string{"true"}), "an unavailable cache is not a validation error")
}

func TestTestCacheDirInsideTheWorkdirIsRefused(t *testing.T) {
	wd := t.TempDir()
	_, _, err := beginTestCache(options.RunOptions{WorkingDir: wd, StepName: "unit", TestCacheDir: filepath.Join(wd, ".cache", "tc")}, []string{"true"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "inside the working directory")
	_, _, err = beginTestCache(options.RunOptions{WorkingDir: wd, StepName: "unit", TestCacheDir: t.TempDir()}, []string{"true"})
	require.NoError(t, err)
}

// The macOS failure (/var is a link to /private/var) on every OS: the workdir is
// reached through a link and the store under it does not exist yet.
func TestTestCacheDirInsideALinkedWorkdirIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows, and the shadow does not run there")
	}
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "wd")
	require.NoError(t, os.Symlink(target, link))
	_, _, err := beginTestCache(options.RunOptions{WorkingDir: link, StepName: "unit", TestCacheDir: filepath.Join(link, ".cache", "tc")}, []string{"true"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "inside the working directory")
	_, _, err = beginTestCache(options.RunOptions{WorkingDir: target, StepName: "unit", TestCacheDir: filepath.Join(link, "new", "tc")}, []string{"true"})
	require.ErrorContains(t, err, "inside the working directory", "a store named through a link into the workdir is inside it too")
}

func TestResolveExistingPrefixKeepsMissingComponents(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows")
	}
	target := t.TempDir()
	want, err := filepath.EvalSymlinks(target)
	require.NoError(t, err)
	link := filepath.Join(t.TempDir(), "l")
	require.NoError(t, os.Symlink(target, link))
	require.Equal(t, filepath.Join(want, "a", "b"), resolveExistingPrefix(filepath.Join(link, "a", "b")))
	require.Equal(t, want, resolveExistingPrefix(link))
}

func TestTestCacheDirRelativeInsideTheWorkdirIsRefused(t *testing.T) {
	wd := t.TempDir()
	t.Chdir(wd)
	_, _, err := beginTestCache(options.RunOptions{WorkingDir: wd, StepName: "unit", TestCacheDir: ".cache/cilock"}, []string{"true"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "inside the working directory")
}
