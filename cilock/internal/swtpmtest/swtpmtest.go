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

// Package swtpmtest finds the swtpm binary for tests that run a software TPM.
// Every such test calls Binary, so they all skip, or all fail, the same way.
package swtpmtest

import (
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"testing"
)

// RequireEnv set to "1" turns a missing swtpm from a skip into a failure. A
// skipped TPM test still counts as a passed package, so a gate that means to
// exercise the TPM paths sets it.
const RequireEnv = "NODETPM_REQUIRE_SWTPM"

// Binary returns the path of swtpm on PATH. Without one it skips the test,
// or fails it when RequireEnv is "1".
func Binary(t testing.TB) string {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err == nil {
		return bin
	}
	if os.Getenv(RequireEnv) == "1" {
		t.Fatalf("swtpm not found on PATH and %s=1; install it (apt-get install swtpm swtpm-tools)", RequireEnv)
	}
	t.Skipf("swtpm not on PATH; set %s=1 to fail instead of skipping", RequireEnv)
	return ""
}

// SocketArgs is the argument list that starts bin as a TPM 2.0 on 127.0.0.1,
// with its state in stateDir, commands on cmdPort and control on ctrlPort.
func SocketArgs(t testing.TB, bin, stateDir, cmdPort, ctrlPort string) []string {
	t.Helper()
	profile := profileArgs(t, bin)
	args := make([]string, 0, 10+len(profile))
	args = append(args, "socket", "--tpm2", "--tpmstate", "dir="+stateDir,
		"--server", "type=tcp,bindaddr=127.0.0.1,port="+cmdPort,
		"--ctrl", "type=tcp,bindaddr=127.0.0.1,port="+ctrlPort,
		"--flags", "not-need-init,startup-clear")
	return append(args, profile...)
}

// profileArgs drops the algorithms the host's OpenSSL cannot run. Wolfi's
// OpenSSL, on the ring runner, has no Camellia and leaves DES off: swtpm 0.10
// then refuses to start the default profile ("Need to start with modified
// OpenSSL config file"), and Ubuntu's libtpms 0.9 started but answered
// TPM_RC_RETRY to every sign, certify and activate (merge group run
// 39894729181). A swtpm too old for profiles (Ubuntu 24.04's 0.7.3) gets no
// flag and starts as it always has.
func profileArgs(t testing.TB, bin string) []string {
	t.Helper()
	out, err := exec.Command(bin, "socket", "--tpm2", "--print-capabilities").Output() //nolint:gosec // bin is swtpm from PATH
	if err != nil {
		t.Fatalf("%s socket --tpm2 --print-capabilities: %v", bin, err)
	}
	var caps struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal(out, &caps); err != nil {
		t.Fatalf("%s --print-capabilities printed no JSON: %v: %q", bin, err, out)
	}
	if !slices.Contains(caps.Features, "profile-opt-remove-disabled") {
		return nil
	}
	return []string{"--profile", "name=custom,remove-disabled=check"}
}
