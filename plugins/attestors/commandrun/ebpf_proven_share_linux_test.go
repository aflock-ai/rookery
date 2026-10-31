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
// generation it reports, and reads no birth time. Where the filesystem keeps
// no generation (overlayfs, tmpfs) no write is bound, and every product is
// admitted by its times and named under products-unverified. This runs real
// writes through every channel on the test's own filesystem and on an
// overlay mounted over it, asserts each output is still a product (nothing a
// main-branch eBPF run admits is lost), and logs the share bound to a written
// file, per filesystem, for the kernel matrix to report.
func TestEBPFProvenShareByFilesystem(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	bin := compileC(t, t.TempDir(), "write_channel", writeChannelCSource)

	native := t.TempDir()
	dirs := map[string]string{"native": native}
	if ovl, ok := mountOverlay(t); ok {
		dirs["overlay"] = ovl.merged
	} else {
		t.Logf("EBPF-PROVEN-SHARE overlay: not measured (overlay mount refused)")
	}
	for _, label := range []string{"native", "overlay"} {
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
			if !slices.Contains(rc.productsUnproven, out) {
				proven++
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
