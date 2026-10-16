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

// jade:ring local

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation/egressguard"
)

// cliReexecEnv makes this test binary act as `cilock` when it is started
// again as a child process. `cilock policy prove` records evidence by
// running its own executable (proveSelfExecutable); under `go test` that
// executable is this binary, so the child must run the CLI instead of the
// tests. Everything else in the package is untouched: without the variable
// TestMain only runs the tests.
const cliReexecEnv = "CILOCK_CLI_TEST_REEXEC"

func TestMain(m *testing.M) {
	// A test that pushes through the transport links this binary as
	// git-remote-pushgate, the way the installers link cilock.
	if IsPushgateTransportInvocation(os.Args[0]) {
		os.Exit(RunPushgateTransport(os.Args[1:], os.Stderr))
	}
	if os.Getenv(cliReexecEnv) == "1" {
		if err := New().Execute(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// No test sees the machine's credential store unless it sets one itself:
	// an ambient session (a remote mint streams the lane's into the worker's
	// default store) made cilock call the platform and send telemetry.
	home, err := isolateCredentialStore()
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolate credential store:", err)
		os.Exit(1)
	}
	// Every test runs behind the egress guard: a request to any non-loopback
	// host is refused and named, and the package fails even when the test
	// that made it passed (#12318).
	code := egressguard.Run(m)
	_ = os.RemoveAll(home)
	os.Exit(code)
}

// isolatedHome is the HOME every test in this package starts with.
var isolatedHome string

func isolateCredentialStore() (string, error) {
	home, err := os.MkdirTemp("", "cilock-cli-test-home-")
	if err != nil {
		return "", err
	}
	isolatedHome = home
	// Go's caches default to paths under HOME. Pin them where they were, so a
	// test's child go build keeps the warm module cache (#12445) instead of
	// fetching into the new HOME through the egress guard.
	if err := pinGoCaches(); err != nil {
		return home, err
	}
	if err := os.Setenv("HOME", home); err != nil {
		return home, err
	}
	if err := os.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config")); err != nil {
		return home, err
	}
	return home, os.Unsetenv("CILOCK_STATE_DIR")
}

// pinGoCaches sets GOPATH, GOMODCACHE and GOCACHE to the values the go
// command resolves under the current HOME, where they are not already set,
// and does the same for the Lean toolchain (ELAN_HOME) and the user cache
// directory: the formal differential tests run `lake`, and elan, left to
// resolve $HOME/.elan under the isolated HOME, found no toolchain and tried
// to download one through the egress guard.
func pinGoCaches() error {
	userHome, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	gopath := os.Getenv("GOPATH")
	if gopath == "" {
		gopath = filepath.Join(userHome, "go")
	}
	for k, v := range map[string]string{
		"GOPATH":         gopath,
		"GOMODCACHE":     filepath.Join(gopath, "pkg", "mod"),
		"GOCACHE":        filepath.Join(cache, "go-build"),
		"ELAN_HOME":      filepath.Join(userHome, ".elan"),
		"XDG_CACHE_HOME": cache,
	} {
		if os.Getenv(k) != "" {
			continue
		}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return nil
}
