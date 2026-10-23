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

package swtpmtest

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeSWTPM writes a swtpm that prints caps for --print-capabilities.
func fakeSWTPM(t *testing.T, caps string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	bin := filepath.Join(t.TempDir(), "swtpm")
	script := "#!/bin/sh\ncat <<'CAPS'\n" + caps + "\nCAPS\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { //nolint:gosec // an executable test stand-in
		t.Fatal(err)
	}
	return bin
}

func TestSocketArgsDropsDisabledAlgorithmsWhenSWTPMCan(t *testing.T) {
	bin := fakeSWTPM(t, `{ "type": "swtpm", "features": [ "tpm-2.0", "cmdarg-profile", "profile-opt-remove-disabled" ], "version": "0.10.2" }`)
	args := SocketArgs(t, bin, "1", "2")
	i := slices.Index(args, "--profile")
	if i < 0 || i+1 >= len(args) || args[i+1] != "name=custom,remove-disabled=check" {
		t.Fatalf("args %q: want --profile name=custom,remove-disabled=check", args)
	}
	if args[0] != "socket" || !slices.Contains(args, "type=tcp,bindaddr=127.0.0.1,port=1") {
		t.Fatalf("args %q lost the socket or port", args)
	}
}

func TestSocketArgsLeavesAnOldSWTPMWithoutAProfile(t *testing.T) {
	bin := fakeSWTPM(t, `{ "type": "swtpm", "features": [ "tpm-1.2", "tpm-2.0", "cmdarg-seccomp" ], "version": "0.7.3" }`)
	if args := SocketArgs(t, bin, "1", "2"); slices.Contains(args, "--profile") {
		t.Fatalf("args %q: swtpm 0.7.3 has no --profile", args)
	}
}

// Ubuntu's AppArmor profile lets /usr/bin/swtpm write only under /tmp and
// /home/*. A ring suite's TMPDIR is in the mint workspace, so a state dir
// taken from it kept swtpm from starting. The state dir is under /tmp
// whatever TMPDIR says, and it is gone when the test ends.
func TestSocketArgsKeepsStateUnderTmpWhateverTMPDIRSays(t *testing.T) {
	bin := fakeSWTPM(t, `{ "type": "swtpm", "features": [ "tpm-2.0" ], "version": "0.7.3" }`)
	t.Setenv("TMPDIR", t.TempDir())
	var state string
	t.Run("start", func(t *testing.T) {
		args := SocketArgs(t, bin, "1", "2")
		i := slices.Index(args, "--tpmstate")
		if i < 0 || i+1 >= len(args) || !strings.HasPrefix(args[i+1], "dir=") {
			t.Fatalf("args %q: no --tpmstate dir=", args)
		}
		state = strings.TrimPrefix(args[i+1], "dir=")
		if filepath.Dir(state) != stateRoot {
			t.Fatalf("state dir %s: want it directly under %s", state, stateRoot)
		}
		if tmp := os.TempDir(); strings.HasPrefix(state, tmp+string(filepath.Separator)) {
			t.Fatalf("state dir %s is under TMPDIR %s", state, tmp)
		}
		if fi, err := os.Stat(state); err != nil || !fi.IsDir() {
			t.Fatalf("state dir %s not created: %v", state, err)
		}
	})
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state dir %s outlived its test: %v", state, err)
	}
}

// A swtpm that dies at startup fails the test with its own words, at once,
// instead of ten seconds of "connection refused".
func TestOpenReportsWhatSWTPMSaidWhenItExits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	bin := filepath.Join(t.TempDir(), "swtpm")
	script := "#!/bin/sh\n" +
		"if [ \"$3\" = --print-capabilities ]; then echo '{\"features\":[\"tpm-2.0\"]}'; exit 0; fi\n" +
		"echo 'SWTPM_NVRAM_Lock_Dir: Could not open lockfile: Permission denied' >&2\n" +
		"exit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { //nolint:gosec // an executable test stand-in
		t.Fatal(err)
	}
	start := time.Now()
	_, err := open(t, bin, 30*time.Second)
	if err == nil || !strings.Contains(err.Error(), "Could not open lockfile: Permission denied") {
		t.Fatalf("open: %v; want swtpm's stderr in the error", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("open took %s to notice swtpm exited", took)
	}
}
