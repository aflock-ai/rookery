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

//go:build darwin

// jade:ring local

package sbcheck

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The committed blob is opaque, so that it is what src/ builds is a gate, not
// a report (macos-es-observer.md section 13.4): rebuild from source, compare
// every byte, then the cdhash, then run the regression cases against the
// blob. clang output is byte-reproducible only on one toolchain, so this
// refuses any other and never skips; the mint routes it to a worker whose
// readiness reports src/toolchain.pin.
func TestBlobIsWhatTheSourceBuilds(t *testing.T) {
	pin, err := os.ReadFile("src/toolchain.pin")
	require.NoError(t, err)
	want := strings.Fields(string(pin))
	require.Len(t, want, 2, "toolchain.pin: want \"<clang identifier> <sdk version>\"")
	out, err := exec.Command("clang", "--version").Output()
	require.NoError(t, err, "clang is required on a Mac that runs this gate")
	m := regexp.MustCompile(`\((clang-[0-9.]+)\)`).FindSubmatch(out)
	require.NotNil(t, m, "clang --version: %s", out)
	sdk, err := exec.Command("xcrun", "--show-sdk-version").Output()
	require.NoError(t, err)
	got := []string{string(m[1]), strings.TrimSpace(string(sdk))}
	require.Equal(t, want, got, "this host's toolchain is not the pinned one; the blob is reproducible only on %v", want)

	dir := t.TempDir()
	for _, f := range []string{"sbcheck.c", "test.c", "Makefile"} {
		b, err := os.ReadFile(filepath.Join("src", f))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, f), b, 0o600))
	}
	run := func(args ...string) {
		cmd := exec.Command("make", args...)
		cmd.Dir = dir
		b, err := cmd.CombinedOutput()
		require.NoError(t, err, "make %v: %s", args, b)
	}
	run()
	built, err := os.ReadFile(filepath.Join(dir, "build", "cilock-sbcheck"))
	require.NoError(t, err)
	require.True(t, bytes.Equal(built, Reader), "src/ does not build the committed blob; rebuild it with make -C src blob on the pinned toolchain")
	cd, err := CDHash(built)
	require.NoError(t, err)
	require.Equal(t, ReaderCDHash, cd)

	// The regression cases, against the committed bytes themselves.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "build", "cilock-sbcheck"), Reader, 0o700)) // #nosec G306 -- an executable in a test temp dir
	run("test")
}
