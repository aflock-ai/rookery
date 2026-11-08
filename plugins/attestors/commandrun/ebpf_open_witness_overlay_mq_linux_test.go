// jade:ring merge-queue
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

// overlayfs's own opens are not the build's. A merged directory's getdents
// reads every layer's directory (ovl_dir_read_merged -> ovl_path_open ->
// dentry_open -> vfs_open), and a chmod of a lower file copies it up
// (ovl_copy_up_data opens the lower file and the upper temp file the same
// way), all outside any open syscall and through the private mounts overlayfs
// cloned for its layers. The open witness counted each as an unrecorded open,
// so every container build carried a false opens-unrecorded gap (spot top1kr,
// docker on AL2023 6.18: every PyPI and Maven build). The witness counts them
// apart, as openWitnessInternal.

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

const overlayWitnessEnv = "COMMANDRUN_TEST_OPEN_WITNESS_OVERLAY_DIR"

func init() {
	if dir := os.Getenv(overlayWitnessEnv); dir != "" {
		os.Exit(overlayWitnessTracee(dir))
	}
}

// overlayWitnessTracee lists the merged directory dir/d (whose entries come
// from both lower layers and the upper one) and chmods dir/lowfile, which
// lives on a lower layer, so the kernel copies it up. Exit 10 or 11 names the
// failed step.
func overlayWitnessTracee(dir string) int {
	ents, err := os.ReadDir(filepath.Join(dir, "d"))
	if err != nil || len(ents) != 3 {
		return 10
	}
	if err := os.Chmod(filepath.Join(dir, "lowfile"), 0o640); err != nil {
		return 11
	}
	return 0
}

func TestEBPFOverlayLayerOpensAreNotUnrecordedOpens(t *testing.T) {
	if os.Getenv(overlayWitnessEnv) != "" {
		t.Skip("tracee")
	}
	root := t.TempDir()
	l1, l2, upper, work, merged := filepath.Join(root, "l1"), filepath.Join(root, "l2"), filepath.Join(root, "upper"),
		filepath.Join(root, "work"), filepath.Join(root, "merged")
	for _, d := range []string{l1, l2, upper, work, merged} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i, layer := range []string{l1, l2, upper} {
		if err := os.Mkdir(filepath.Join(layer, "d"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(layer, "d", []string{"a", "b", "c"}[i]), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(l2, "lowfile"), []byte("lower bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := "lowerdir=" + l1 + ":" + l2 + ",upperdir=" + upper + ",workdir=" + work
	if err := unix.Mount("overlay", merged, "overlay", 0, opts); err != nil {
		t.Skipf("cannot mount overlayfs here: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(merged, unix.MNT_DETACH) })

	rc := ebpfRace(t, overlayWitnessEnv, merged)
	if rc.ExitCode != 0 {
		t.Fatalf("tracee exit %d", rc.ExitCode)
	}
	// On every kernel none of overlayfs's own opens is an unrecorded one.
	assertWitness(t, rc, 0, true)
	// Three layer directories at the merged readdir, and the copy-up's lower
	// file and upper temp file. Before 6.12 most of those opens never reach
	// the witness's vfs_open return at all (measured with every bucket: 6.1
	// and 6.6 witness 1 internal open, 5.15 none, 6.12 five), so they cannot
	// be a false gap there and the count is asserted from 6.12 on.
	d := rc.Summary.Diagnostics
	if kernelAtLeast(t, 6, 12) && d.OpenWitnessInternal < 3 {
		t.Errorf("openWitnessInternal = %d, want at least 3: overlayfs's layer opens were not counted as its own",
			d.OpenWitnessInternal)
	}
	t.Logf("openWitnessInternal = %d on %s", d.OpenWitnessInternal, orderingKernel())
}

// kernelAtLeast reports whether the running kernel is major.minor or later.
func kernelAtLeast(t *testing.T, major, minor int) bool {
	t.Helper()
	var maj, min int
	if _, err := fmt.Sscanf(orderingKernel(), "%d.%d", &maj, &min); err != nil {
		t.Fatalf("kernel release %q: %v", orderingKernel(), err)
	}
	return maj > major || (maj == major && min >= minor)
}
