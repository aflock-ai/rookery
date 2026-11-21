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

//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/rootgate"
)

// fileCapE2EGrant is the set docs/design/planned/cilock-file-capabilities.md
// names for a traced run, installed permitted-only as that doc says.
const fileCapE2EGrant = "cap_bpf,cap_perfmon,cap_setpcap,cap_sys_admin,cap_sys_chroot=p"

// nobodyID is the unprivileged uid and gid the built cilock runs as.
const nobodyID = 65534

// A cilock built the way releases are (CGO_ENABLED=0, which links purego's
// fakecgo through the PIV signer) and given real file capabilities starts on
// every command and traces a build that holds nothing (#21644). Root installs
// the capabilities; the binary then runs as nobody, the user a file-capability
// install serves. Run it as root on a Linux mint worker through jade fleet exec.
func TestFileCapRealCapabilitiesStartAndTrace(t *testing.T) {
	rootgate.Require(t, "to setcap a built cilock and run it as another user")
	setcap, err := exec.LookPath("setcap")
	if err != nil {
		t.Fatalf("setcap is not on PATH: %v", err)
	}
	dir, err := os.MkdirTemp("", "cilock-filecap-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: nobody must reach the binary
		t.Fatal(err)
	}
	// The key is written and chowned while root still owns work, so no
	// process running as nobody can swap a symlink in under the root write.
	key := filepath.Join(work, "key.pem")
	writeE2EKey(t, key)
	if err := os.Chown(key, nobodyID, nobodyID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(work, nobodyID, nobodyID); err != nil {
		t.Fatal(err)
	}

	bin := filepath.Join(dir, "cilock")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cilock: %v\n%s", err, out)
	}
	if out, err := exec.Command(setcap, fileCapE2EGrant, bin).CombinedOutput(); err != nil { //nolint:gosec // G204: fixed grant, test-built path
		t.Fatalf("setcap: %v\n%s", err, out)
	}

	run := func(args ...string) (string, string, int) {
		t.Helper()
		c := exec.Command(bin, args...) //nolint:gosec // G204: the binary this test built
		c.Dir = work
		c.Env = []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME=" + work, "XDG_CONFIG_HOME=" + filepath.Join(work, ".config"),
			// eBPF or nothing: a ptrace fallback would never use the grant.
			"CILOCK_TRACE_MODE=ebpf",
		}
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobodyID, Gid: nobodyID, Groups: []uint32{}}}
		var stdout, stderr bytes.Buffer
		c.Stdout, c.Stderr = &stdout, &stderr
		err := c.Run()
		var exitErr *exec.ExitError
		switch {
		case err == nil:
			return stdout.String(), stderr.String(), 0
		case errors.As(err, &exitErr):
			return stdout.String(), stderr.String(), exitErr.ExitCode()
		default:
			t.Fatalf("run %v: %v", args, err)
			return "", "", -1
		}
	}

	if out, errOut, code := run("version"); code != 0 {
		t.Fatalf("cilock version under %s exited %d\nstdout:\n%s\nstderr:\n%s", fileCapE2EGrant, code, out, errOut)
	}

	out, errOut, code := run("run", "--step", "filecap-e2e", "--trace", "--offline", "-a", "environment",
		"--signer-file-key-path", key, "-o", "out.json", "--", "cat", "/proc/self/status")
	if code != 0 {
		t.Fatalf("cilock run --trace under %s exited %d\nstdout:\n%s\nstderr:\n%s", fileCapE2EGrant, code, out, errOut)
	}
	// The traced build read its own sets after its execve.
	want := map[string]string{
		"CapInh": "0000000000000000", "CapPrm": "0000000000000000", "CapEff": "0000000000000000",
		"CapBnd": "0000000000000000", "CapAmb": "0000000000000000", "NoNewPrivs": "1",
	}
	got := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if _, named := want[k]; ok && named {
			got[k] = strings.TrimSpace(v)
		}
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("the traced build's %s = %q, want %q", k, got[k], v)
		}
	}

	env, err := os.ReadFile(filepath.Join(work, "out.json"))
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(env, &envelope); err != nil {
		t.Fatalf("out.json: %v", err)
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`"source":"file-capabilities"`, `"forkThreadDropped":true`, `"dropped":false`, `"retained":[`,
		`"drop":"file-capabilities"`,
	} {
		if !bytes.Contains(payload, []byte(s)) {
			t.Errorf("the attestation does not record %s", s)
		}
	}

	// =ep: the kernel would refuse the drop's re-exec (EPERM), so cilock
	// refuses the start itself and names the install that works.
	epGrant := strings.TrimSuffix(fileCapE2EGrant, "=p") + "=ep"
	if out, err := exec.Command(setcap, epGrant, bin).CombinedOutput(); err != nil { //nolint:gosec // G204: fixed grant, test-built path
		t.Fatalf("setcap %s: %v\n%s", epGrant, err, out)
	}
	out, errOut, code = run("version")
	if code != 70 || !strings.Contains(errOut, "setcap <set>=p") || strings.Contains(errOut, "panic") {
		t.Fatalf("cilock version under %s exited %d, want 70 naming =p\nstdout:\n%s\nstderr:\n%s", epGrant, code, out, errOut)
	}
}

func writeE2EKey(t *testing.T, path string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
