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
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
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
	args := SocketArgs(t, bin, "/state", "1", "2")
	i := slices.Index(args, "--profile")
	if i < 0 || i+1 >= len(args) || args[i+1] != "name=custom,remove-disabled=check" {
		t.Fatalf("args %q: want --profile name=custom,remove-disabled=check", args)
	}
	if args[0] != "socket" || !slices.Contains(args, "dir=/state") || !slices.Contains(args, "type=tcp,bindaddr=127.0.0.1,port=1") {
		t.Fatalf("args %q lost the socket, state or port", args)
	}
}

func TestSocketArgsLeavesAnOldSWTPMWithoutAProfile(t *testing.T) {
	bin := fakeSWTPM(t, `{ "type": "swtpm", "features": [ "tpm-1.2", "tpm-2.0", "cmdarg-seccomp" ], "version": "0.7.3" }`)
	if args := SocketArgs(t, bin, "/state", "1", "2"); slices.Contains(args, "--profile") {
		t.Fatalf("args %q: swtpm 0.7.3 has no --profile", args)
	}
}
