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

// Package swtpmtest finds and starts swtpm for tests that run a software TPM.
// Every such test calls Binary, so they all skip, or all fail, the same way,
// and jade's ring finds those tests by that call (jade/cmd/ring_swtpm.go).
package swtpmtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

// RequireEnv set to "1" turns a missing swtpm from a skip into a failure. A
// skipped TPM test still counts as a passed package, so a gate that means to
// exercise the TPM paths sets it.
const RequireEnv = "NODETPM_REQUIRE_SWTPM"

// stateRoot is where SocketArgs puts swtpm's state, never os.TempDir().
// Ubuntu's AppArmor profile for /usr/bin/swtpm (/etc/apparmor.d/usr.bin.swtpm)
// lets it write only under /tmp/** and owner @{HOME}/**, with @{HOME} being
// /home/*/ or /root/. A ring suite's TMPDIR is a directory in the mint
// workspace and a worker's home can be /Users/ci, so a t.TempDir() state dir
// sits outside both: swtpm exits 1 with "SWTPM_NVRAM_Lock_Dir: Could not open
// lockfile: Permission denied" before it opens a port, and the test saw only
// "connection refused".
const stateRoot = "/tmp"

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

// Open starts bin, from Binary, as a fresh TPM 2.0 on 127.0.0.1 and returns a
// connection to it. Each call is a separate TPM with its own state; the
// process, connection and state end with the test. If swtpm exits, or does
// not answer within ten seconds, the test fails with what swtpm wrote to
// stderr.
func Open(t testing.TB, bin string) transport.TPM {
	t.Helper()
	tpm, err := open(t, bin, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return tpm
}

func open(t testing.TB, bin string, wait time.Duration) (transport.TPM, error) {
	t.Helper()
	cp, pp := freePort(t), freePort(t)
	var stderr syncBuffer
	cmd := exec.Command(bin, SocketArgs(t, bin, cp, pp)...) //nolint:gosec // bin is swtpm from PATH
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", bin, err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	// Registered after SocketArgs' RemoveAll, so it runs first: swtpm is gone
	// before its state directory is.
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })
	cfg := tcp.Config{CommandAddress: "127.0.0.1:" + cp, PlatformAddress: "127.0.0.1:" + pp}
	for deadline := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		tpm, err := tcp.Open(cfg)
		if err == nil {
			t.Cleanup(func() { _ = tpm.Close() })
			return tpm, nil
		}
		select {
		case werr := <-exited:
			exited <- werr // for the cleanup
			return nil, fmt.Errorf("swtpm exited before answering (%v); stderr: %q", werr, stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("swtpm did not answer on 127.0.0.1:%s within %s: %v; stderr: %q", cp, wait, err, stderr.String())
		}
	}
}

// SocketArgs is the argument list that starts bin as a TPM 2.0 on 127.0.0.1,
// commands on cmdPort and control on ctrlPort. It makes the state directory
// itself, under stateRoot, and removes it when the test ends.
func SocketArgs(t testing.TB, bin, cmdPort, ctrlPort string) []string {
	t.Helper()
	stateDir, err := os.MkdirTemp(stateRoot, "swtpm-state-")
	if err != nil {
		t.Fatalf("swtpm state dir under %s: %v", stateRoot, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	profile := profileArgs(t, bin)
	args := make([]string, 0, 10+len(profile))
	args = append(args, "socket", "--tpm2", "--tpmstate", "dir="+stateDir,
		"--server", "type=tcp,bindaddr=127.0.0.1,port="+cmdPort,
		"--ctrl", "type=tcp,bindaddr=127.0.0.1,port="+ctrlPort,
		"--flags", "not-need-init,startup-clear")
	return append(args, profile...)
}

func freePort(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // only the port number is wanted
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

// syncBuffer holds swtpm's stderr: exec copies into it from its own goroutine
// while the wait loop may read it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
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
