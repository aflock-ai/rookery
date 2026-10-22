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

//go:build unix

// jade:ring local

package nodestatus

import (
	"errors"
	"net"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

// swtpm starts a software TPM, or skips when swtpm is not installed.
func swtpm(t *testing.T) transport.TPM {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip("swtpm not on PATH")
	}
	port := func() string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()
		_, p, _ := net.SplitHostPort(l.Addr().String())
		return p
	}
	cp, pp := port(), port()
	cmd := exec.Command(bin, "socket", "--tpm2", "--tpmstate", "dir="+t.TempDir(),
		"--server", "type=tcp,bindaddr=127.0.0.1,port="+cp, "--ctrl", "type=tcp,bindaddr=127.0.0.1,port="+pp,
		"--flags", "not-need-init,startup-clear")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		tpm, err := tcp.Open(tcp.Config{CommandAddress: "127.0.0.1:" + cp, PlatformAddress: "127.0.0.1:" + pp})
		if err == nil {
			t.Cleanup(func() { _ = tpm.Close() })
			return tpm
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

// The node key's digest and attributes are what the TPM reports for the
// loaded object, and a blob from another TPM does not load.
func TestDeviceTPMReadsTheLoadedKeyBack(t *testing.T) {
	tpm := swtpm(t)
	d := DeviceTPM{T: tpm}
	ek, err := d.EKSHA256()
	if err != nil || len(ek) != 64 {
		t.Fatalf("ek %q: %v", ek, err)
	}
	srk, err := nodetpm.CreateSRK(tpm)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := nodetpm.CreateKey(tpm, srk, nodetpm.SigningKeyTemplate())
	nodetpm.Flush(tpm, srk)
	if err != nil {
		t.Fatal(err)
	}
	k, err := d.ReadNodeKey(*blob)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"fixedTPM", "fixedParent", "sensitiveDataOrigin", "sign", "no-restricted"} {
		if !slices.Contains(k.Attributes, a) {
			t.Errorf("attributes %v lack %s", k.Attributes, a)
		}
	}
	var le *KeyLoadError
	if _, err := (DeviceTPM{T: swtpm(t)}).ReadNodeKey(*blob); !errors.As(err, &le) {
		t.Errorf("a key blob from another TPM: err %v, want a KeyLoadError", err)
	}
}
