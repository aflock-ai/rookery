// jade:ring local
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

//go:build linux

package commandrun

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A mapped-image ExeDigest carries the image it measures: its identity
// (device, inode, change time, size) and its resolved path, taken at the exec
// from the kernel's record or the descriptor that was hashed, so a later
// check can bind to what ran without reading any name after the build
// (vhclimb toolstate ruling, "identity at exec, no post-build reads").

func wantImage(t *testing.T, got execImage, path string, st syscall.Stat_t) {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	want := execImage{path: real, id: fileIdentity{dev: uint64(st.Dev), ino: st.Ino, ctimeSec: int64(st.Ctim.Sec), ctimeNsec: int64(st.Ctim.Nsec), size: st.Size}} //nolint:unconvert // Stat_t widths differ by GOARCH
	if got != want {
		t.Fatalf("exeImage = %+v, want %+v", got, want)
	}
}

func TestEBPFExecve_MappedImageRecordsItsIdentity(t *testing.T) {
	kernelProtects(t)
	img := stageImage(t, "#!/bin/sh\necho identity\n")
	ev := img.event(t, reapedPID(t), 10*time.Second)
	ev.KPath = img.path // the kernel names the image
	ev.MntNs, ev.MntNsValid = 4026531841, true
	pi := record(t, ev)
	if pi.ExeDigestSource != ExeDigestSourceMappedImage {
		t.Fatalf("label = %q, want %q", pi.ExeDigestSource, ExeDigestSourceMappedImage)
	}
	if pi.exeImage.at != ev.TimestampNs || pi.execMntNs != ev.MntNs {
		t.Fatalf("exeImage.at %d, execMntNs %d, want the exec event's %d, %d", pi.exeImage.at, pi.execMntNs, ev.TimestampNs, ev.MntNs)
	}
	pi.exeImage.at = 0
	wantImage(t, pi.exeImage, img.path, img.st)
}

func TestEBPFExecve_DowngradedDigestRecordsNoIdentity(t *testing.T) {
	kernelProtects(t)
	img := stageImage(t, "#!/bin/sh\necho fresh\n")
	ev := img.event(t, reapedPID(t), 0) // an image as new as its exec is not proven
	ev.KPath = img.path
	ev.MntNs, ev.MntNsValid = 4026531841, true
	pi := record(t, ev)
	if pi.ExeDigestSource == ExeDigestSourceMappedImage {
		t.Fatalf("label = %q for an image changed at its exec", pi.ExeDigestSource)
	}
	if pi.exeImage != (execImage{}) {
		t.Fatalf("exeImage = %+v beside a %q digest, want none", pi.exeImage, pi.ExeDigestSource)
	}
	if pi.execMntNs != ev.MntNs {
		t.Fatalf("execMntNs = %d, want %d: the namespace is recorded whatever the image's label", pi.execMntNs, ev.MntNs)
	}
}

func TestPtraceMeasure_MappedImageRecordsItsIdentity(t *testing.T) {
	image := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(image, []byte("an executable image"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(image, old, old); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(image, &st); err != nil {
		t.Fatal(err)
	}
	pctx := newDigestTestContext(t)
	procInfo := pctx.getProcInfo(1)
	pctx.measureExecutedImage(procInfo, image, image)
	if procInfo.ExeDigestSource != ExeDigestSourceMappedImage {
		t.Skipf("this kernel or filesystem does not prove write-protection (source %q, reason %q)",
			procInfo.ExeDigestSource, procInfo.ExeDigestDowngradeReason)
	}
	wantImage(t, procInfo.exeImage, image, st)
}

// The identity moves with the label: a reset or a downgrade clears it, so a
// later exec never inherits an earlier one's image.
func TestSetExeDigest_IdentityOnlyBesideAMappedImage(t *testing.T) {
	id := execImage{id: fileIdentity{dev: 1, ino: 2, ctimeSec: 3, ctimeNsec: 4, size: 5}, path: "/usr/bin/tool"}
	var pi ProcessInfo
	pi.setExeDigest(nil, ExeDigestSourceMappedImage, "", id)
	if pi.exeImage != id {
		t.Fatalf("mapped image: exeImage = %+v, want %+v", pi.exeImage, id)
	}
	pi.setExeDigest(nil, "", "", execImage{})
	if pi.exeImage != (execImage{}) {
		t.Fatalf("reset: exeImage = %+v, want none", pi.exeImage)
	}
	pi.setExeDigest(nil, ExeDigestSourcePathHash, ExeDigestDowngradeUnprotected, id)
	if pi.exeImage != (execImage{}) {
		t.Fatalf("path hash: exeImage = %+v, want none", pi.exeImage)
	}
}

// The path is the image's, not the caller's spelling: an exec through a
// symlink records where the image really is.
func TestPtraceMeasure_ImagePathResolvesASymlinkSpelling(t *testing.T) {
	dir := t.TempDir()
	image := filepath.Join(dir, "image")
	if err := os.WriteFile(image, []byte("an executable image behind a link"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(image, old, old); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "cargo")
	if err := os.Symlink(image, link); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(image, &st); err != nil {
		t.Fatal(err)
	}
	pctx := newDigestTestContext(t)
	procInfo := pctx.getProcInfo(1)
	pctx.measureExecutedImage(procInfo, link, link)
	if procInfo.ExeDigestSource != ExeDigestSourceMappedImage {
		t.Skipf("this kernel or filesystem does not prove write-protection (source %q)", procInfo.ExeDigestSource)
	}
	wantImage(t, procInfo.exeImage, image, st)
}
