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

package nix

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Every input that is a path and comes from the
// step's environment or flags means a path in the step's working directory,
// not the directory cilock was started from. The launch directory holds a
// decoy at each relative path, pointing somewhere else.
func TestEveryPathInputResolvesAgainstTheStepDirectory(t *testing.T) {
	type row struct {
		name string
		// setup places the step's file or link in wd and a decoy in launch, and returns the environment,
		// the attestor's profile flag, its lock flag, and what to check.
		setup func(t *testing.T, f *fakeStore, launch, wd string) (env map[string]string, mutate func(a *Attestor, root string), check func(t *testing.T, a *Attestor))
	}
	link := func(t *testing.T, dir, name, target string) {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
		require.NoError(t, os.Symlink(target, filepath.Join(dir, name)))
	}
	profileRow := func(name string, mk func(env map[string]string, a *Attestor, rel string), rel string) row {
		return row{name, func(t *testing.T, f *fakeStore, launch, wd string) (map[string]string, func(*Attestor, string), func(*testing.T, *Attestor)) {
			decoy, real := f.obj("decoy-profile", "d"), f.obj("step-profile", "s")
			for _, p := range []string{decoy, real} {
				f.reqs[p] = nil
				f.claimTruth(p)
			}
			link(t, launch, rel, decoy)
			link(t, wd, rel, real)
			env := map[string]string{}
			return env, func(a *Attestor, _ string) { mk(env, a, rel) }, func(t *testing.T, a *Attestor) {
				require.Equal(t, []string{real}, a.Roots)
				require.NotNil(t, a.Profile)
				require.Equal(t, real, a.Profile.StorePath)
			}
		}}
	}
	confRow := func(name string, place func(t *testing.T, dir string) map[string]string) row {
		return row{name, func(t *testing.T, f *fakeStore, launch, wd string) (map[string]string, func(*Attestor, string), func(*testing.T, *Attestor)) {
			place(t, launch) // the decoy says nothing that matters
			env := place(t, wd)
			return env, func(a *Attestor, root string) { a.profileFlag = root }, func(t *testing.T, a *Attestor) {
				require.Empty(t, a.ClosureDigest, "the step's configuration selects a remote store")
				require.Zero(t, f.requisiteCalls)
			}
		}}
	}
	put := func(t *testing.T, dir, rel string) {
		content := "require-sigs = true\n" // the decoy says nothing that matters
		if filepath.Base(dir) == "step" {
			content = "store = ssh://h.example.org\n"
		}
		writeConf(t, filepath.Join(dir, rel), content)
	}

	rows := []row{
		profileRow("NIX_PROFILES", func(env map[string]string, a *Attestor, rel string) { env["NIX_PROFILES"] = rel }, "profile"),
		profileRow("--attestor-nix-profile", func(env map[string]string, a *Attestor, rel string) { a.profileFlag = rel }, "profile"),
		{"flake lock flag", func(t *testing.T, f *fakeStore, launch, wd string) (map[string]string, func(*Attestor, string), func(*testing.T, *Attestor)) {
			writeConf(t, filepath.Join(launch, "locks", "flake.lock"), `{"nodes":{"root":{}},"root":"root","version":7,"decoy":true}`)
			step := `{"nodes":{"root":{}},"root":"root","version":7}`
			writeConf(t, filepath.Join(wd, "locks", "flake.lock"), step)
			sum := sha256.Sum256([]byte(step))
			return map[string]string{}, func(a *Attestor, root string) { a.flakeLockFlag = "locks/flake.lock"; a.profileFlag = root }, func(t *testing.T, a *Attestor) {
				require.NotNil(t, a.FlakeLock)
				require.Equal(t, hex.EncodeToString(sum[:]), a.FlakeLock.SHA256)
			}
		}},
		confRow("NIX_CONF_DIR", func(t *testing.T, dir string) map[string]string {
			put(t, dir, "conf/nix.conf")
			return map[string]string{"NIX_CONF_DIR": "conf"}
		}),
		confRow("NIX_USER_CONF_FILES", func(t *testing.T, dir string) map[string]string {
			put(t, dir, "ci/nix.conf")
			return map[string]string{"NIX_USER_CONF_FILES": "ci/nix.conf"}
		}),
		confRow("include in a file", func(t *testing.T, dir string) map[string]string {
			writeConf(t, filepath.Join(dir, "ci", "nix.conf"), "include extra/more.conf\n")
			put(t, dir, "ci/extra/more.conf")
			return map[string]string{"NIX_USER_CONF_FILES": "ci/nix.conf"}
		}),
		confRow("include in NIX_CONFIG", func(t *testing.T, dir string) map[string]string {
			put(t, dir, "ci/extra.conf")
			return map[string]string{"NIX_CONFIG": "include ci/extra.conf"}
		}),
		confRow("XDG_CONFIG_HOME", func(t *testing.T, dir string) map[string]string {
			put(t, dir, "xdg/nix/nix.conf")
			return map[string]string{"XDG_CONFIG_HOME": "xdg"}
		}),
		confRow("XDG_CONFIG_DIRS", func(t *testing.T, dir string) map[string]string {
			put(t, dir, "xdgdirs/nix/nix.conf")
			return map[string]string{"XDG_CONFIG_HOME": filepath.Join(t.TempDir(), "none"), "XDG_CONFIG_DIRS": "xdgdirs"}
		}),
		confRow("HOME-derived configuration", func(t *testing.T, dir string) map[string]string {
			put(t, dir, "home/.config/nix/nix.conf")
			return map[string]string{"HOME": "home", "XDG_CONFIG_HOME": unset}
		}),
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			base := t.TempDir()
			launch, wd := filepath.Join(base, "launch"), filepath.Join(base, "step")
			require.NoError(t, os.MkdirAll(launch, 0o755))
			require.NoError(t, os.MkdirAll(wd, 0o755))
			t.Chdir(launch)

			f := newFakeStore(t)
			root := f.obj("base-profile", "b")
			f.reqs[root] = nil
			f.claimTruth(root)
			env, mutate, check := r.setup(t, f, launch, wd)
			a := withStore(f, env)
			mutate(a, root)
			a.getenv = quietEnv(t, env) // the mutation may have added variables
			attest(t, a, wd)
			check(t, a)
		})
	}
}

// If a relative path cannot be placed because the working directory is not
// known, nothing is guessed: a gap, and no closure.
func TestRelativeInputsWithoutAWorkingDirectoryFailClosed(t *testing.T) {
	tr, gaps := readTrust(quietEnv(t, map[string]string{"NIX_USER_CONF_FILES": "ci/nix.conf"}), t.TempDir(), "")
	require.False(t, tr.complete)
	require.Contains(t, strings.Join(gaps, "\n"), "working directory")

	f := newFakeStore(t)
	p := f.obj("profile", "p")
	f.reqs[p] = nil
	f.claimTruth(p)
	a := withStore(f, map[string]string{"NIX_PROFILES": "profile"})
	roots := a.resolveRoots("")
	require.Empty(t, roots)
	require.True(t, a.rootsIncomplete)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "working directory")
}
