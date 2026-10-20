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

// The cases and their expected labels come from the Lean model in
// formal/tracer-parity (TracerParity/ExecImage.lean), which proves the label is
// mapped-image exactly when the image is named, on a filesystem the kernel
// serves, under a kernel whose ETXTBSY holds, and still protected after the
// read. This file only realizes each case on disk and runs the real code.

package commandrun

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestFormalExecImageReleases(t *testing.T) {
	for _, tc := range formalExecImageReleases {
		if got := etxtbsyProtectionForRelease(tc.Release); got != tc.Want {
			t.Errorf("etxtbsyProtectionForRelease(%q) = %v, the model says %v", tc.Release, got, tc.Want)
		}
	}
}

func TestFormalExecImageLabels(t *testing.T) {
	restoreFS, restoreKernel := imageFilesystemProbe, kernelETXTBSYProtection
	t.Cleanup(func() { imageFilesystemProbe, kernelETXTBSYProtection = restoreFS, restoreKernel })

	for _, tc := range formalExecImageCases {
		t.Run(tc.Name, func(t *testing.T) {
			dir := t.TempDir()
			content := []byte("exec image " + tc.Name)
			image := filepath.Join(dir, "image")
			program := filepath.Join(dir, "program")
			for _, p := range []string{image, program} {
				if err := os.WriteFile(p, content, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			exe := realizeImageName(t, tc.Image, dir, image)

			imageFilesystemProbe = func(string) (bool, bool) { return tc.FS == "owned", tc.FS != "unknown" }
			kernelETXTBSYProtection = func() imageProtection { return etxtbsyProtectionForRelease(tc.Release) }

			// The first hashed read is the image's when it is read at all, else the
			// program's. A lapse retargets the name and leaves the image's inode
			// alone, so only the re-check after the read can see it.
			pctx := newDigestTestContext(t)
			reads := 0
			pctx.testDuringHashedRead = func() {
				reads++
				if reads == 1 && !tc.Held && tc.Image == "named" {
					if err := os.Remove(exe); err != nil {
						t.Errorf("staging the lapse: %v", err)
					}
					if err := os.Symlink(filepath.Join(dir, "gone"), exe); err != nil {
						t.Errorf("staging the lapse: %v", err)
					}
				}
			}

			pi := &ProcessInfo{}
			pctx.applyImageMeasurement(pi, program, pctx.measureImage(nil, exe, program))

			if want := map[bool]int{true: 2, false: 1}[tc.Reads]; reads != want {
				t.Fatalf("%d hashed reads, want %d: the model says the image is read=%v", reads, want, tc.Reads)
			}
			if pi.ExeDigestSource != tc.Source || pi.ExeDigestDowngradeReason != tc.Reason {
				t.Fatalf("labelled %q/%q, the model says %q/%q", pi.ExeDigestSource, pi.ExeDigestDowngradeReason,
					tc.Source, tc.Reason)
			}
			if got, want := firstHex(pi.ExeDigest), sha256Hex(t, content); got != want {
				t.Fatalf("exe digest %s, want %s", got, want)
			}
		})
	}
}

// realizeImageName returns a path whose stat says what the case names: a
// symlink to the image (named), the image unlinked and reached through
// /proc/self/fd (st_nlink 0), or a path that does not exist (the stat fails).
// It checks namedImage agrees, so a case cannot pass on a realization that
// went wrong.
func realizeImageName(t *testing.T, kind, dir, image string) string {
	t.Helper()
	var exe string
	switch kind {
	case "named":
		exe = filepath.Join(dir, "exe")
		if err := os.Symlink(image, exe); err != nil {
			t.Fatal(err)
		}
	case "unnamed":
		f, err := os.Open(image)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		if err := os.Remove(image); err != nil {
			t.Fatal(err)
		}
		exe = fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	case "unknown":
		exe = filepath.Join(dir, "missing")
	default:
		t.Fatalf("unknown image kind %q", kind)
	}
	named, known := namedImage(exe)
	if want := map[string][2]bool{"named": {true, true}, "unnamed": {false, true}, "unknown": {false, false}}[kind]; [2]bool{named, known} != want {
		t.Fatalf("namedImage(%s) = (%v, %v), the case needs %v", kind, named, known, want)
	}
	return exe
}
