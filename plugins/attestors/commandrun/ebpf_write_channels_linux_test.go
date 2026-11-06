// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux

package commandrun

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// byteChannelCSource changes argv[2]'s bytes through the channel argv[1]
// names, with no write(2): truncate by path or by descriptor, an O_TRUNC open
// of a non-empty file, and a reflink from argv[3]. Each mode first opens
// argv[2] for write without writing, so the trace has the name; only the
// channel's own event can make it a counted product. fallocate's tests are
// TestFallocate* in package ebpf.
const byteChannelCSource = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <linux/fs.h>

int main(int argc, char **argv) {
    const char *mode = argv[1], *out = argv[2];
    if (!strcmp(mode, "truncate-same")) {
        struct stat st;
        int fd = open(out, O_WRONLY);
        if (fd < 0 || fstat(fd, &st) != 0 || close(fd) != 0) return 2;
        return truncate(out, st.st_size) != 0;
    }
    if (!strcmp(mode, "ftruncate-same")) {
        struct stat st;
        int fd = open(out, O_WRONLY);
        return fd < 0 || fstat(fd, &st) != 0 || ftruncate(fd, st.st_size) != 0;
    }
    if (!strcmp(mode, "truncate")) {
        int fd = open(out, O_WRONLY);
        if (fd < 0 || close(fd) != 0) return 2;
        return truncate(out, 3) != 0;
    }
    if (!strcmp(mode, "ftruncate")) {
        int fd = open(out, O_WRONLY | O_CREAT, 0644);
        return fd < 0 || ftruncate(fd, 4096) != 0;
    }
    if (!strcmp(mode, "otrunc") || !strcmp(mode, "otrunc-empty")) {
        int fd = open(out, O_WRONLY | O_TRUNC);
        return fd < 0 || close(fd) != 0;
    }
    if (!strcmp(mode, "ficlone")) {
        int in = open(argv[3], O_RDONLY);
        int fd = open(out, O_WRONLY | O_CREAT, 0644);
        if (in < 0 || fd < 0) return 2;
        return ioctl(fd, FICLONE, in) != 0;
    }
    return 9;
}
`

// reflinkSupported reports whether dir's filesystem clones a file (FICLONE):
// ext4 and tmpfs answer EOPNOTSUPP, xfs with reflink=1 and btrfs clone.
func reflinkSupported(t *testing.T, dir string) bool {
	t.Helper()
	src, err := os.CreateTemp(dir, "reflink-src")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	if _, err := src.WriteString("probe"); err != nil {
		t.Fatal(err)
	}
	dst, err := os.CreateTemp(dir, "reflink-dst")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dst.Close() }()
	err = unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())) //nolint:gosec // descriptors fit an int
	if err == nil {
		return true
	}
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTTY) {
		return false
	}
	t.Fatalf("FICLONE probe: %v", err)
	return false
}

// mountReflinkFS mounts a filesystem that reflinks (xfs with reflink=1, else
// btrfs) on a loop device over a sparse image in the test's temp directory
// and returns its mount point; cleanup unmounts it, then frees the loop
// device. It skips only when the host cannot: not root, no loop devices, or
// no tool to make or attach the filesystem. Any later failure fails.
func mountReflinkFS(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("mounting a reflink filesystem needs root")
	}
	if _, err := os.Stat("/dev/loop-control"); err != nil {
		t.Skipf("no loop devices: %v", err)
	}
	fstype, mkfs := "xfs", []string{"mkfs.xfs", "-q", "-m", "reflink=1"}
	if _, err := exec.LookPath(mkfs[0]); err != nil {
		fstype, mkfs = "btrfs", []string{"mkfs.btrfs", "-q"}
		if _, err := exec.LookPath(mkfs[0]); err != nil {
			t.Skip("neither mkfs.xfs nor mkfs.btrfs is installed")
		}
	}
	losetup, err := exec.LookPath("losetup")
	if err != nil {
		t.Skipf("no losetup: %v", err)
	}
	base := t.TempDir()
	img, mnt := filepath.Join(base, "reflink.img"), filepath.Join(base, "mnt")
	f, err := os.Create(img) //nolint:gosec // G304: a path the test made
	if err != nil {
		t.Fatal(err)
	}
	// Sparse, and over xfs's 300 MiB floor.
	if err := f.Truncate(512 << 20); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(mkfs[0], append(mkfs[1:], img)...).CombinedOutput(); err != nil { //nolint:gosec // G204: a fixed tool on a path the test made
		t.Fatalf("%s: %v\n%s", mkfs[0], err, out)
	}
	out, err := exec.Command(losetup, "--find", "--show", img).Output() //nolint:gosec // G204: as above
	if err != nil {
		t.Fatalf("losetup --find --show %s: %v", img, err)
	}
	dev := strings.TrimSpace(string(out))
	t.Cleanup(func() {
		if out, err := exec.Command(losetup, "-d", dev).CombinedOutput(); err != nil { //nolint:gosec // G204: as above
			t.Errorf("losetup -d %s: %v\n%s", dev, err, out)
		}
	})
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(dev, mnt, fstype, 0, ""); err != nil {
		t.Fatalf("mount %s (%s) on %s: %v", dev, fstype, mnt, err)
	}
	// Registered after the detach, so it runs before it.
	t.Cleanup(func() {
		if err := unix.Unmount(mnt, 0); err != nil {
			t.Errorf("unmount %s: %v", mnt, err)
			_ = unix.Unmount(mnt, unix.MNT_DETACH)
		}
	})
	if err := os.Chmod(mnt, 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
		t.Fatal(err)
	}
	if !reflinkSupported(t, mnt) {
		t.Fatalf("%s on %s does not reflink", fstype, mnt)
	}
	return mnt
}

// The channels that change a file's bytes without vfs_write each report the
// file they changed (do_truncate, vfs_clone_file_range fexit), so
// a product made only that way is bound to its file by identity: in the
// written set, a product, and not unproven.
func TestEBPFByteChannelsWithoutWriteCountTheFile(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	dir := t.TempDir()
	bin := compileC(t, dir, "byte_channel", byteChannelCSource)
	for _, c := range []struct {
		mode     string
		existing bool // out holds bytes before the trace
	}{
		{"truncate", true},
		{"ftruncate", false},
		{"otrunc", true},
		{"ficlone", false},
	} {
		t.Run(c.mode, func(t *testing.T) {
			at := dir
			if c.mode == "ficlone" && !reflinkSupported(t, dir) {
				at = mountReflinkFS(t)
			}
			in := filepath.Join(at, c.mode+".in")
			out := filepath.Join(at, c.mode+".out")
			if err := os.WriteFile(in, []byte("0123456789abcdef"), 0o644); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			if c.existing {
				if err := os.WriteFile(out, []byte("written before the trace"), 0o644); err != nil { //nolint:gosec // as above
					t.Fatal(err)
				}
			}
			rc := runUnderEBPFRun(t, []string{bin, c.mode, out, in})
			if missing := channelHooksMissing(rc, c.mode); len(missing) > 0 {
				assertChannelFallback(t, rc, c.mode, out, missing)
				return
			}
			if !inWrittenSet(t, rc, out) {
				t.Errorf("%s: %s is not in the written set", c.mode, out)
			}
			if !provenProduct(rc, out) {
				t.Errorf("%s: %s is not a product bound by identity", c.mode, out)
			}
		})
	}
}

// channelHooks are the programs each mode's change is reported through.
var channelHooks = map[string][]string{
	"truncate":       {"fexit_do_truncate", "fentry_notify_change"},
	"ftruncate":      {"fexit_do_truncate", "fentry_notify_change"},
	"otrunc":         {"fexit_do_truncate", "fentry_notify_change"},
	"truncate-same":  {"fexit_do_truncate", "fentry_notify_change"},
	"ftruncate-same": {"fexit_do_truncate", "fentry_notify_change"},
	"otrunc-empty":   {"fexit_do_truncate", "fentry_notify_change"},
	"ficlone":        {"fexit_vfs_clone_file_range"},
}

// channelHooksMissing names the hooks mode's change goes through that this
// kernel did not attach (do_truncate is pruned at 5.10 and 5.11 for its
// arity, for one).
func channelHooksMissing(rc *CommandRun, mode string) []string {
	hooks, ok := channelHooks[mode]
	if !ok {
		panic("no channel hooks listed for mode " + mode)
	}
	var out []string
	for _, h := range hooks {
		if slices.Contains(rc.writeHooksMissing, h) {
			out = append(out, h)
		}
	}
	return out
}

// assertChannelFallback holds a run whose channel hook is missing to the
// fallback the run names: the hook in the diagnostics, and the file changed
// only through it neither in the written set nor proven by identity.
func assertChannelFallback(t *testing.T, rc *CommandRun, mode, out string, missing []string) {
	t.Helper()
	t.Logf("%s: channel hooks %v missing on this kernel; checking the named fallback", mode, missing)
	for _, h := range missing {
		if !slices.Contains(rc.Summary.Diagnostics.EBPFWriteHooksMissing, h) {
			t.Errorf("%s: %s missing but not named in ebpfWriteHooksMissing %v", mode, h, rc.Summary.Diagnostics.EBPFWriteHooksMissing)
		}
	}
	if inWrittenSet(t, rc, out) {
		t.Errorf("%s: %s is in the written set with its only channel hook missing", mode, out)
	}
	if provenProduct(rc, out) {
		t.Errorf("%s: %s is proven by identity with its only channel hook missing", mode, out)
	}
}

// inWrittenSet reports whether any traced process wrote out's inode.
func inWrittenSet(t *testing.T, rc *CommandRun, out string) bool {
	t.Helper()
	id, err := inodeGeneration(out)
	if err != nil {
		t.Fatalf("identity of %s: %v", out, err)
	}
	for i := range rc.Processes {
		if _, ok := rc.Processes[i].writtenInodes[id]; ok {
			return true
		}
	}
	return false
}

// provenProduct reports whether out is a product the run proved: in
// TraceOutputs, not admitted on its times alone, not listed unverified.
func provenProduct(rc *CommandRun, out string) bool {
	if _, ok := rc.TraceOutputs()[out]; !ok {
		return false
	}
	if slices.Contains(rc.productsUnproven, out) {
		return false
	}
	return !slices.Contains(rc.Summary.Diagnostics.ProductsUnverifiedPaths, out)
}

// A truncation counts a file only when it moved the size. One to the size
// the file already has (truncate, ftruncate, O_TRUNC on an empty file)
// leaves a file that existed before the trace as it was, and that file must
// not become a written, proven product.
func TestEBPFChannelsCountOnlyAChange(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	dir := t.TempDir()
	bin := compileC(t, dir, "byte_channel", byteChannelCSource)
	const before = "written before the trace"
	for _, c := range []struct {
		mode    string
		changes bool
		empty   bool // out exists before the trace with no bytes
	}{
		{"truncate", true, false},
		{"truncate-same", false, false},
		{"ftruncate-same", false, false},
		{"otrunc", true, false},
		{"otrunc-empty", false, true},
	} {
		t.Run(c.mode, func(t *testing.T) {
			in := filepath.Join(dir, c.mode+".in")
			out := filepath.Join(dir, c.mode+".out")
			if err := os.WriteFile(in, []byte(before), 0o644); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			initial := before
			if c.empty {
				initial = ""
			}
			if err := os.WriteFile(out, []byte(initial), 0o644); err != nil { //nolint:gosec // as above
				t.Fatal(err)
			}
			rc := runUnderEBPFRun(t, []string{bin, c.mode, out, in})
			if rc.ExitCode != 0 {
				t.Fatalf("%s: the tracee exited %d, so its call failed", c.mode, rc.ExitCode)
			}
			if missing := channelHooksMissing(rc, c.mode); len(missing) > 0 {
				assertChannelFallback(t, rc, c.mode, out, missing)
				return
			}
			if got := inWrittenSet(t, rc, out); got != c.changes {
				t.Errorf("%s: %s in the written set = %v, want %v", c.mode, out, got, c.changes)
			}
			if got := provenProduct(rc, out); got != c.changes {
				t.Errorf("%s: %s a proven product = %v, want %v", c.mode, out, got, c.changes)
			}
		})
	}
}
