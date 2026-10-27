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

// Package testhome is the TestMain harness every cilock test package
// installs: the test binary gets a fresh HOME, no test can reach the
// machine's credential store unless it sets one itself, and every test runs
// behind the egress guard.
//
// cilock resolves an enrolled agent principal from the user's config
// directory and signs with it silently, and that credential outranks every
// flag. A remote mint streams the lane's credential into the worker's
// default store, so a test that did not choose its own store found a session
// there and called the platform (#12318). A static scan of test sources
// cannot see every way a test reaches that store (#11258), so the store is
// made unreachable at run time instead.
package testhome

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/egressguard"
)

// Main isolates the credential store, runs the tests behind the egress
// guard, removes the isolated HOME and returns the exit code. A package's
// TestMain is `os.Exit(testhome.Main(m))`.
func Main(m *testing.M) int {
	_, cleanup, err := Isolate()
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolate credential store:", err)
		return 1
	}
	code := egressguard.Run(m)
	cleanup()
	return code
}

// isolatedEnv marks a process whose environment this harness already
// isolated. A test that re-runs its own test binary as a child (to read a
// store from a second process, say) hands the child the environment it chose
// on purpose, CILOCK_STATE_DIR included. The child's TestMain must keep that,
// not unset it, and must not remove the parent's HOME when it exits.
const isolatedEnv = "CILOCK_TESTHOME_ISOLATED"

// Isolate points HOME and XDG_CONFIG_HOME at a new temporary directory and
// unsets CILOCK_STATE_DIR, so the default cilock store resolves inside it, and
// unsets the runner's CI identity (AmbientCIIdentityEnv).
// It returns that directory and a cleanup that removes it. In a child of an
// already isolated test binary it changes nothing and returns the inherited
// HOME with a cleanup that does nothing. Use it directly only from a TestMain
// that must do more than Main does.
func Isolate() (string, func(), error) {
	if inheritedIsolation(os.Getenv(isolatedEnv)) {
		return os.Getenv("HOME"), func() {}, nil
	}
	home, err := os.MkdirTemp("", "cilock-test-home-")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(home) }
	// Go's caches default to paths under HOME. Pin them where they were, so a
	// test's child go build keeps the warm module cache (#12445) instead of
	// fetching into the new HOME through the egress guard.
	if err := pinCaches(); err != nil {
		return home, cleanup, err
	}
	if err := os.Setenv("HOME", home); err != nil {
		return home, cleanup, err
	}
	if err := os.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config")); err != nil {
		return home, cleanup, err
	}
	if err := os.Setenv(isolatedEnv, home); err != nil {
		return home, cleanup, err
	}
	for _, k := range AmbientCIIdentityEnv() {
		if err := os.Unsetenv(k); err != nil {
			return home, cleanup, err
		}
	}
	return home, cleanup, os.Unsetenv("CILOCK_STATE_DIR")
}

// AmbientCIIdentityEnv names the variables through which a CI job hands
// cilock a workload identity: the OIDC token request credentials
// (attestation.CIOIDCCredentialEnvVars) and the provider markers
// auth.CIProviderFromEnv reads. Isolate unsets them, the way it unsets
// CILOCK_STATE_DIR: on a GitHub Actions runner `--archivista-oidc` defaults
// on from ACTIONS_ID_TOKEN_REQUEST_URL, and a test that built an Archivista
// client asked the runner for a job token, which failed the test in CI and
// nowhere else. A test that wants a CI identity sets one with t.Setenv.
func AmbientCIIdentityEnv() []string {
	return append(attestation.CIOIDCCredentialEnvVars(), "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI")
}

// inheritedIsolation reports whether marker names a live home this harness
// made: a directory named cilock-test-home-* directly under the temp
// directory. A marker that names anything else, or nothing that exists (a
// stale or hand-set variable in the ambient environment), does not skip
// isolation.
func inheritedIsolation(marker string) bool {
	if marker == "" || filepath.Dir(marker) != filepath.Clean(os.TempDir()) ||
		!strings.HasPrefix(filepath.Base(marker), "cilock-test-home-") {
		return false
	}
	// Look the name up inside the temp directory, never by the path as given:
	// the checks above pinned it to one element there.
	info, err := fs.Lstat(os.DirFS(filepath.Clean(os.TempDir())), filepath.Base(marker))
	return err == nil && info.IsDir()
}

// pinCaches sets GOPATH, GOMODCACHE and GOCACHE to the values the go command
// resolves under the current HOME, where they are not already set, and does
// the same for the Lean toolchain (ELAN_HOME) and the user cache directory:
// the formal differential tests run `lake`, and elan, left to resolve
// $HOME/.elan under the isolated HOME, found no toolchain and tried to
// download one through the egress guard.
//
// A process started with no HOME (a test that execs this binary with a
// minimal environment, as safefs does) has no home caches to keep: whatever
// cannot be resolved is left unset, and isolation goes ahead regardless. A
// missing HOME is never a reason to run without an isolated one.
func pinCaches() error {
	pins := map[string]string{}
	if userHome, err := os.UserHomeDir(); err == nil {
		gopath := os.Getenv("GOPATH")
		if gopath == "" {
			gopath = filepath.Join(userHome, "go")
		}
		pins["GOPATH"] = gopath
		pins["GOMODCACHE"] = filepath.Join(gopath, "pkg", "mod")
		pins["ELAN_HOME"] = filepath.Join(userHome, ".elan")
	}
	if cache, err := os.UserCacheDir(); err == nil {
		pins["GOCACHE"] = filepath.Join(cache, "go-build")
		pins["XDG_CACHE_HOME"] = cache
	}
	for k, v := range pins {
		if os.Getenv(k) != "" {
			continue
		}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return nil
}
