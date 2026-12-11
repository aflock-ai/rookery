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
	"runtime"
	"testing"

	"github.com/aflock-ai/rookery/attestation/egressguard"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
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
	// Set TMPDIR before Isolate: it recognises a re-executed test by its
	// isolated HOME being directly under the same temporary directory.
	cleanTemp, err := symlinkTempRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "symlink test temp root:", err)
		os.Exit(1)
	}
	// No test sees the machine's credential store unless it sets one itself:
	// an ambient session (a remote mint streams the lane's into the worker's
	// default store) made cilock call the platform and send telemetry. This
	// is testhome.Main with the re-exec prelude above it.
	home, cleanup, err := testhome.Isolate()
	if err != nil {
		cleanTemp()
		fmt.Fprintln(os.Stderr, "isolate credential store:", err)
		os.Exit(1)
	}
	isolatedHome = home
	// Every test runs behind the egress guard: a request to any non-loopback
	// host is refused and named, and the package fails even when the test
	// that made it passed (#12318).
	code := egressguard.Run(m)
	cleanup()
	cleanTemp()
	os.Exit(code)
}

// isolatedHome is the HOME every test in this package starts with.
var isolatedHome string

// A portable cli test can run only on Linux even in a mint with a Darwin
// leg. Give every such test the macOS /var symlink condition (#25626), so
// using a raw t.TempDir() as CILOCK_STATE_DIR fails in the real store.
// Keep an existing symlinked root, including the one a child inherits.
func symlinkTempRoot() (func(), error) {
	if runtime.GOOS != "linux" {
		return func() {}, nil
	}
	tmp := os.TempDir()
	real, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		return nil, err
	}
	if real != filepath.Clean(tmp) {
		return func() {}, nil
	}
	root, err := os.MkdirTemp(tmp, "c")
	if err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(root) }
	link := filepath.Join(root, "var")
	if err = os.Mkdir(filepath.Join(root, "tmp"), 0o700); err == nil {
		err = os.Symlink("tmp", link)
	}
	if err == nil {
		err = os.Setenv("TMPDIR", link)
	}
	if err != nil {
		cleanup()
		return nil, err
	}
	return cleanup, nil
}
