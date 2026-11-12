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
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// The eBPF exec event now carries the kernel's record of the image inode at
// exec (dev, ino, ctime, size). These tests build the event the tracepoint
// emits for a real temp file and drive the whole recording path: hash, compare
// against the kernel's record, label. See
// docs/design/planned/ebpf-exec-image-binding.md.

// monoNow is CLOCK_MONOTONIC in ns, the clock bpf_ktime_get_ns reads.
func monoNow(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

// kernelProtects pins the two environment checks (filesystem, kernel version)
// so a case that is about the image's state gives the same answer on a
// 6.12 worker or an overlayfs runner as on a 6.8 ext4 laptop.
func kernelProtects(t *testing.T) {
	t.Helper()
	fs, kp := imageFilesystemProbe, kernelETXTBSYProtection
	imageFilesystemProbe = func(string) (bool, bool) { return true, true }
	kernelETXTBSYProtection = func() imageProtection { return protectionGuaranteed }
	t.Cleanup(func() { imageFilesystemProbe, kernelETXTBSYProtection = fs, kp })
}

// stagedImage is a temp executable and the stat the kernel's exec-time record
// stands for.
type stagedImage struct {
	path    string
	content []byte
	st      syscall.Stat_t
}

func stageImage(t *testing.T, content string) *stagedImage {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &stagedImage{path: p, content: []byte(content)}
	if err := syscall.Stat(p, &s.st); err != nil {
		t.Fatal(err)
	}
	return s
}

// event is the tracepoint-shaped exec event for the image's state as staged.
// execAfter says when the exec happened, relative to now: a positive offset
// puts the exec that long after the file was last changed, which is how a
// test stages a binary older than the 2 second margin without sleeping.
func (s *stagedImage) event(t *testing.T, pid int, execAfter time.Duration) *ebpf.ExecveEvent {
	t.Helper()
	ev := execEvent(uint32(pid), s.path, "tool", s.path+"\x00")
	ev.TimestampNs = uint64(int64(monoNow(t)) + int64(execAfter))
	ev.ImageIno, ev.ImageDev = s.st.Ino, uint64(s.st.Dev)
	ev.ImageIDValid, ev.ImageNamed, ev.ImageStateValid = true, true, true
	ev.ImageCtimeSec, ev.ImageCtimeNsec = int64(s.st.Ctim.Sec), uint32(s.st.Ctim.Nsec) //nolint:gosec // a stat's nanoseconds
	ev.ImageSize = uint64(s.st.Size)                                                   //nolint:gosec // a regular file's size
	return ev
}

func record(t *testing.T, ev *ebpf.ExecveEvent) *ProcessInfo {
	t.Helper()
	pctx := newDigestTestContext(t)
	recordEBPFExecve(pctx, ev)
	pi := pctx.processes[int(ev.PID)]
	if pi == nil {
		t.Fatal("no ProcessInfo recorded")
	}
	return pi
}

// rewriteInPlace replaces the bytes of path with others of the same length,
// keeping the inode and the size, after the kernel's inode clock has moved so
// the write is stamped with a later ctime than the one staged.
func rewriteInPlace(t *testing.T, path string, content []byte) {
	t.Helper()
	var before syscall.Stat_t
	if err := syscall.Stat(path, &before); err != nil {
		t.Fatal(err)
	}
	waitForCtimeTick(t, path)
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(content, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var after syscall.Stat_t
	if err := syscall.Stat(path, &after); err != nil {
		t.Fatal(err)
	}
	if after.Ino != before.Ino || after.Size != before.Size {
		t.Fatalf("the rewrite was not in place: ino %d->%d size %d->%d", before.Ino, after.Ino, before.Size, after.Size)
	}
}

// An unmodified binary, older than the margin at its exec, on a filesystem and
// kernel that protect it: the digest is of the mapped image.
func TestEBPFExecve_UnmodifiedImageIsMappedImage(t *testing.T) {
	kernelProtects(t)
	img := stageImage(t, "#!/bin/sh\necho original\n")
	pi := record(t, img.event(t, reapedPID(t), 10*time.Second))

	if pi.ExeDigestSource != ExeDigestSourceMappedImage || pi.ExeDigestDowngradeReason != "" {
		t.Fatalf("label = %q/%q, want %q with no downgrade reason", pi.ExeDigestSource, pi.ExeDigestDowngradeReason, ExeDigestSourceMappedImage)
	}
	if got, want := firstHex(pi.ExeDigest), sha256Hex(t, img.content); got != want {
		t.Fatalf("ExeDigest = %s, want the image's %s", got, want)
	}
}

// weakDevInoOnly is the check the design rejects: the hashed file is the
// inode the kernel named, and nothing says its bytes are the ones that were
// mapped. It is here to show, on the case below, that it gives the wrong
// answer. It is never called by production code.
func weakDevInoOnly(ev *ebpf.ExecveEvent, hashed syscall.Stat_t) bool {
	return ev.ImageIDValid && ev.ImageIno == hashed.Ino && ev.ImageDev == uint64(hashed.Dev)
}

// The attack: the binary runs and exits, and before the hash runs its owner
// rewrites it in place with the same size. Device and inode never move.
func TestEBPFExecve_SwappedImageIsNotMappedImage(t *testing.T) {
	kernelProtects(t)
	original := "#!/bin/sh\necho original\n"
	swapped := "#!/bin/sh\necho EVIL!!!!\n"
	if len(original) != len(swapped) {
		t.Fatal("test bug: the swap must keep the size")
	}
	img := stageImage(t, original)
	ev := img.event(t, reapedPID(t), 10*time.Second)

	rewriteInPlace(t, img.path, []byte(swapped))
	var now syscall.Stat_t
	if err := syscall.Stat(img.path, &now); err != nil {
		t.Fatal(err)
	}

	// Red demonstration: a checker that compares only (dev, ino) would label
	// the swapped bytes as the image that ran.
	if !weakDevInoOnly(ev, now) {
		t.Fatal("the weakened dev+ino checker refused the swap, so this test no longer shows why ctime is compared")
	}

	pi := record(t, ev)
	if pi.ExeDigestSource == ExeDigestSourceMappedImage {
		t.Fatalf("a same-size in-place rewrite after the exec was labelled %q (digest %s of bytes that never ran)",
			pi.ExeDigestSource, firstHex(pi.ExeDigest))
	}
	if pi.ExeDigestSource != ExeDigestSourcePathHash || pi.ExeDigestDowngradeReason != ExeDigestDowngradeUnprotected {
		t.Fatalf("label = %q/%q, want %q/%q", pi.ExeDigestSource, pi.ExeDigestDowngradeReason,
			ExeDigestSourcePathHash, ExeDigestDowngradeUnprotected)
	}
}

// Every way the kernel's record can fail to vouch for the hashed bytes, one
// at a time, each against an otherwise perfect event.
func TestEBPFExecve_ImageStateRefusals(t *testing.T) {
	kernelProtects(t)
	cases := []struct {
		name   string
		mutate func(img *stagedImage, ev *ebpf.ExecveEvent)
		want   string // downgrade reason
	}{
		{"ctime within 2s of the exec", func(_ *stagedImage, ev *ebpf.ExecveEvent) {
			ev.TimestampNs -= uint64(9500 * time.Millisecond) // exec 0.5s after the file changed
		}, ExeDigestDowngradeUnprotected},
		{"exec before the ctime", func(_ *stagedImage, ev *ebpf.ExecveEvent) {
			ev.TimestampNs -= uint64(30 * time.Second)
		}, ExeDigestDowngradeUnprotected},
		{"no timestamp", func(_ *stagedImage, ev *ebpf.ExecveEvent) { ev.TimestampNs = 0 }, ExeDigestDowngradeUnprotected},
		{"state flag clear", func(_ *stagedImage, ev *ebpf.ExecveEvent) {
			ev.ImageStateValid = false
			ev.ImageCtimeSec, ev.ImageCtimeNsec, ev.ImageSize = 0, 0, 0
		}, ExeDigestDowngradeUnprotected},
		{"ctime seconds differ, same dev and inode", func(_ *stagedImage, ev *ebpf.ExecveEvent) { ev.ImageCtimeSec-- }, ExeDigestDowngradeUnprotected},
		{"ctime nanoseconds differ, same dev and inode", func(_ *stagedImage, ev *ebpf.ExecveEvent) { ev.ImageCtimeNsec++ }, ExeDigestDowngradeUnprotected},
		{"size differs", func(_ *stagedImage, ev *ebpf.ExecveEvent) { ev.ImageSize++ }, ExeDigestDowngradeUnprotected},
		{"entry-kprobe fallback", func(_ *stagedImage, ev *ebpf.ExecveEvent) {
			ev.FromEntry = true
			ev.ImageIDValid, ev.ImageNamed, ev.ImageStateValid = false, false, false
		}, ExeDigestDowngradeNotKernelBound},
		{"interpreter exec", func(_ *stagedImage, ev *ebpf.ExecveEvent) {
			ev.ImageNamed, ev.ImageStateValid = false, false
		}, ExeDigestDowngradeNotKernelBound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img := stageImage(t, "image bytes")
			ev := img.event(t, reapedPID(t), 10*time.Second)
			tc.mutate(img, ev)
			pi := record(t, ev)
			if pi.ExeDigestSource != ExeDigestSourcePathHash || pi.ExeDigestDowngradeReason != tc.want {
				t.Fatalf("label = %q/%q, want %q/%q", pi.ExeDigestSource, pi.ExeDigestDowngradeReason, ExeDigestSourcePathHash, tc.want)
			}
		})
	}
}

// The inode number in the event is not the inode at the path (a reused
// number, or a different file renamed into place). digestOpened refuses to
// hash at all (tracing_ebpf_linux.go digestOpened), which is stricter than a
// path-hash label: no digest, and never mapped-image.
func TestEBPFExecve_InodeMismatchHasNoDigest(t *testing.T) {
	kernelProtects(t)
	img := stageImage(t, "image bytes")
	ev := img.event(t, reapedPID(t), 10*time.Second)
	ev.ImageIno++
	pi := record(t, ev)
	if pi.ExeDigestSource == ExeDigestSourceMappedImage || len(pi.ExeDigest) != 0 {
		t.Fatalf("a path whose inode is not the exec'd one got digest %v labelled %q", pi.ExeDigest, pi.ExeDigestSource)
	}
}

// The filesystem and kernel checks, on the descriptor that was hashed.
func TestEBPFExecve_EnvironmentRefusals(t *testing.T) {
	img := stageImage(t, "image bytes")
	for _, tc := range []struct {
		name  string
		owned bool
		known bool
		prot  imageProtection
	}{
		{"filesystem the kernel does not serve", false, true, protectionGuaranteed},
		{"filesystem unknown", false, false, protectionGuaranteed},
		{"kernel 6.11/6.12", true, true, protectionNotGuaranteed},
		{"kernel unknown", true, true, protectionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, kp := imageFilesystemProbe, kernelETXTBSYProtection
			defer func() { imageFilesystemProbe, kernelETXTBSYProtection = fs, kp }()
			imageFilesystemProbe = func(string) (bool, bool) { return tc.owned, tc.known }
			kernelETXTBSYProtection = func() imageProtection { return tc.prot }
			pi := record(t, img.event(t, reapedPID(t), 10*time.Second))
			if pi.ExeDigestSource != ExeDigestSourcePathHash || pi.ExeDigestDowngradeReason != ExeDigestDowngradeUnprotected {
				t.Fatalf("label = %q/%q, want path-hash/unprotected-measurement", pi.ExeDigestSource, pi.ExeDigestDowngradeReason)
			}
		})
	}
}
