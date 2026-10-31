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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// The eBPF backend binds a write to a file by dev, ino and the inode
// generation it reports, and reads no birth time. The generation comes from
// FS_IOC_GETVERSION or, where the filesystem has no such ioctl (tmpfs), from
// its file handle. On overlayfs nothing gives one yet, and every product is
// named under products-unverified (no-generation). This runs real writes
// through every channel on the test's own filesystem, on tmpfs and on an
// overlay, asserts each output is a product, that it is proven where the
// filesystem gives a generation, and logs the share per filesystem for the
// kernel matrix to report.
func TestEBPFProvenShareByFilesystem(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	bin := compileC(t, t.TempDir(), "write_channel", writeChannelCSource)

	dirs := map[string]string{"native": t.TempDir()}
	if d, ok := mountTmpfs(t); ok {
		dirs["tmpfs"] = d
	} else {
		t.Logf("EBPF-PROVEN-SHARE tmpfs: not measured (tmpfs mount refused)")
	}
	if ovl, ok := mountOverlay(t); ok {
		dirs["overlay"] = ovl.merged
	} else {
		t.Logf("EBPF-PROVEN-SHARE overlay: not measured (overlay mount refused)")
	}
	for _, label := range []string{"native", "tmpfs", "overlay"} {
		dir, ok := dirs[label]
		if !ok {
			continue
		}
		fs := fsName(dir)
		proven, total := 0, 0
		for _, mode := range []string{"write", "copy_file_range", "sendfile", "splice", "writev"} {
			in := filepath.Join(dir, mode+".in")
			out := filepath.Join(dir, mode+".out")
			if err := os.WriteFile(in, []byte("0123456789abcdef"), 0o644); err != nil {
				t.Fatal(err)
			}
			rc := runUnderEBPFRun(t, []string{bin, mode, out, in})
			_, product := rc.TraceOutputs()[out]
			if !product {
				t.Errorf("%s on %s (%s): the output is not a product", mode, label, fs)
				continue
			}
			total++
			switch why := rc.productsUnprovenReason[out]; {
			case !slices.Contains(rc.productsUnproven, out):
				proven++
			case slices.Contains([]string{"ext4", "xfs", "btrfs", "tmpfs"}, fs):
				// ext4, xfs and btrfs answer FS_IOC_GETVERSION; tmpfs's
				// handle carries its generation.
				t.Errorf("%s on %s (%s): unverified (%s), want proven", mode, label, fs, why)
			case fs == "overlayfs" && why != unprovenNoGeneration:
				t.Errorf("%s on %s (%s): reason %q, want %q", mode, label, fs, why, unprovenNoGeneration)
			}
		}
		t.Logf("EBPF-PROVEN-SHARE %s fs=%s proven=%d/%d", label, fs, proven, total)
	}
}

// One write on overlayfs reaches two inodes, and the trace must name both:
// the overlay's (vfs_write: the overlay's dev, the upper's ino, generation 0)
// and the upper layer's (vfs_iter_write to 6.6, backing_file_write_iter from
// 6.8: the upper filesystem's dev and the same ino). The upper identity is
// the only one with a generation, so it is what binds a product on an
// overlay to the write.
func TestEBPFOverlayWriteNamesTheUpperInode(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	bin := compileC(t, t.TempDir(), "write_channel", writeChannelCSource)
	ovl, ok := mountOverlay(t)
	if !ok {
		t.Skip("overlay mount refused")
	}
	in, out := filepath.Join(ovl.merged, "w.in"), filepath.Join(ovl.merged, "w.out")
	if err := os.WriteFile(in, []byte("0123456789abcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	rc := runUnderEBPFRun(t, []string{bin, "write", out, in})
	if len(rc.writeHooksMissing) > 0 {
		t.Fatalf("write hooks missing on this kernel: %v", rc.writeHooksMissing)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	o, _ := fileIDOf(info)
	ui, err := os.Stat(ovl.upper)
	if err != nil {
		t.Fatal(err)
	}
	up, _ := fileIDOf(ui)
	var sawOverlay, sawUpper bool
	for i := range rc.Processes {
		for id := range rc.Processes[i].writtenInodes {
			switch {
			case id.ino != o.ino:
			case id.dev == o.dev:
				sawOverlay = true
			case id.dev == up.dev:
				sawUpper = true
			}
		}
	}
	if !sawOverlay || !sawUpper || o.dev == up.dev {
		t.Fatalf("one write on overlayfs: overlay identity %v, upper identity %v (overlay dev %d, upper dev %d), want both", sawOverlay, sawUpper, o.dev, up.dev)
	}
}

// overlayMount is an overlay mounted over the test's temp directory.
type overlayMount struct {
	merged, upper string
}

// mountOverlay mounts an overlay with an empty lower layer over the test's
// temp directory.
func mountOverlay(t *testing.T) (overlayMount, bool) {
	t.Helper()
	base := t.TempDir()
	lower, upper, work, merged := filepath.Join(base, "l"), filepath.Join(base, "u"), filepath.Join(base, "w"), filepath.Join(base, "m")
	for _, d := range []string{lower, upper, work, merged} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work)
	if err := unix.Mount("overlay", merged, "overlay", 0, opts); err != nil {
		return overlayMount{}, false
	}
	t.Cleanup(func() { _ = unix.Unmount(merged, unix.MNT_DETACH) })
	if err := os.Chmod(merged, 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
		t.Fatal(err)
	}
	return overlayMount{merged: merged, upper: upper}, true
}

// mountTmpfs mounts a tmpfs over a fresh temp directory.
func mountTmpfs(t *testing.T) (string, bool) {
	t.Helper()
	dir := t.TempDir()
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=16m,mode=0777"); err != nil {
		return "", false
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	return dir, true
}

// fsName names the filesystem dir is on, by its statfs magic.
func fsName(dir string) string {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return "unknown"
	}
	switch uint64(st.Type) { //nolint:gosec,unconvert // Type's width and sign differ across GOARCH
	case unix.EXT4_SUPER_MAGIC:
		return "ext4"
	case unix.OVERLAYFS_SUPER_MAGIC:
		return "overlayfs"
	case unix.TMPFS_MAGIC:
		return "tmpfs"
	case unix.XFS_SUPER_MAGIC:
		return "xfs"
	case unix.BTRFS_SUPER_MAGIC:
		return "btrfs"
	}
	return fmt.Sprintf("0x%x", uint64(st.Type)) //nolint:gosec,unconvert // as above
}
