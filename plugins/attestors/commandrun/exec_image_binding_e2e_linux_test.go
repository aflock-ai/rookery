// jade:ring local
// Copyright 2026 The Rookery Contributors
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

//go:build linux

package commandrun

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// agedExecutable copies /bin/true into a temp dir and waits until its ctime
// is older than the 2 second margin, the only way to stage a file the proof
// may bind: ctime cannot be set from user space.
func agedExecutable(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "aged-true")
	copyFile(t, "/bin/true", bin)
	deadline := time.Now().Add(10 * time.Second)
	for {
		var st syscall.Stat_t
		if err := syscall.Stat(bin, &st); err != nil {
			t.Fatal(err)
		}
		if time.Since(time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))) > execImageAgeMargin+500*time.Millisecond { //nolint:unconvert // Stat_t widths differ by arch
			return bin
		}
		if time.Now().After(deadline) {
			t.Fatal("the staged binary did not age past the margin")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func execRecord(t *testing.T, procs []ProcessInfo, bin string) *ProcessInfo {
	t.Helper()
	for i := range procs {
		if procs[i].Program == bin {
			return &procs[i]
		}
	}
	t.Fatalf("no process record for %s among %d records", bin, len(procs))
	return nil
}

// On a real kernel, an aged unmodified binary exec'd under the eBPF backend
// is labelled mapped-image wherever the environment protects a mapped image
// (the filesystem is kernel-served and the kernel is not 6.11 or 6.12), and
// a labelled path hash with a reason everywhere else. The kernel matrix runs
// this on each cell; the log line is the per-cell outcome. It skips where eBPF
// cannot load.
func TestEBPF_E2E_AgedImageIsMappedImage(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)

	bin := agedExecutable(t)
	procs := runUnderEBPF(t, []string{bin})
	pi := execRecord(t, procs, bin)

	owned, known := imageFilesystemProbe(bin)
	wantMapped := known && owned && kernelETXTBSYProtection() == protectionGuaranteed
	rel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	t.Logf("kernel %s protection=%v fs owned=%v known=%v -> exedigest %q/%q", strings.TrimSpace(string(rel)), kernelETXTBSYProtection(), owned, known,
		pi.ExeDigestSource, pi.ExeDigestDowngradeReason)
	if wantMapped {
		if pi.ExeDigestSource != ExeDigestSourceMappedImage || pi.ExeDigestDowngradeReason != "" {
			t.Fatalf("label = %q/%q on a protected environment, want mapped-image", pi.ExeDigestSource, pi.ExeDigestDowngradeReason)
		}
	} else if pi.ExeDigestSource != ExeDigestSourcePathHash || pi.ExeDigestDowngradeReason != ExeDigestDowngradeUnprotected {
		t.Fatalf("label = %q/%q on an unprotected environment, want path-hash/unprotected-measurement", pi.ExeDigestSource, pi.ExeDigestDowngradeReason)
	}
	if got, want := firstHex(pi.ExeDigest), sha256OfFile(t, bin); got != want {
		t.Fatalf("ExeDigest = %s, want the binary's %s", got, want)
	}
}

// The swap on a real kernel: the binary runs, exits, and the same script
// rewrites it in place with the same size before the tracer's hash can
// have run. Whatever the hash race does, the record is either the ORIGINAL
// bytes under mapped-image (the hash won the race, and that is right) or a
// labelled path hash. A mapped-image digest of the new bytes is the bug.
func TestEBPF_E2E_SwappedImageIsNeverMappedImageOfNewBytes(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)

	bin := agedExecutable(t)
	original := sha256OfFile(t, bin)
	script := bin + ".sh"
	body := "#!/bin/sh\n" + bin + "\nprintf X | dd of=" + bin + " bs=1 count=1 conv=notrunc 2>/dev/null\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	procs := runUnderEBPF(t, []string{"/bin/sh", script})
	pi := execRecord(t, procs, bin)
	if pi.ExeDigestSource == ExeDigestSourceMappedImage {
		if got := firstHex(pi.ExeDigest); got != original {
			t.Fatalf("mapped-image digest %s is not the original bytes %s: bytes that did not run were attested as the image", got, original)
		}
		return
	}
	if pi.ExeDigestSource != ExeDigestSourcePathHash || pi.ExeDigestDowngradeReason == "" {
		t.Fatalf("label = %q/%q, want mapped-image of the original bytes or a labelled path hash", pi.ExeDigestSource, pi.ExeDigestDowngradeReason)
	}
}
