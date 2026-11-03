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

// A pidfd is not an input. Since v6.9 (commit cb12fd8e0dab "pidfd: add
// pidfs") the kernel opens every pidfd on pidfs with dentry_open, so
// clone(CLONE_PIDFD) and pidfd_open reach vfs_open, the open witness's hook,
// outside any open syscall. Go's os/exec takes a pidfd for every child since
// Go 1.23, so on a 6.9+ kernel every go build counted one "unrecorded open"
// per process it spawned (1504 for a coredns build on 6.18) and its trace
// carried a false opens-unrecorded gap. The witness counts them apart.

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	pidfdWitnessEnv = "COMMANDRUN_TEST_OPEN_WITNESS_PIDFD_DIR"
	pidfdWitnessN   = 3
	// PID_FS_MAGIC, include/uapi/linux/magic.h (6.9+).
	pidFSMagic = 0x50494446
)

func init() {
	if os.Getenv(pidfdWitnessEnv) != "" {
		os.Exit(pidfdWitnessTracee())
	}
}

// pidfdWitnessTracee takes pidfdWitnessN pidfds with pidfd_open and spawns
// one child, which os/exec does with clone(CLONE_PIDFD) where the kernel has
// it. Exit 10 or 11 names the failed step.
func pidfdWitnessTracee() int {
	for i := 0; i < pidfdWitnessN; i++ {
		fd, err := unix.PidfdOpen(os.Getpid(), 0)
		if err != nil {
			return 10
		}
		_ = unix.Close(fd)
	}
	if err := exec.Command("/bin/true").Run(); err != nil {
		return 11
	}
	return 0
}

// kernelHasPidfs reports whether a pidfd on this kernel is a pidfs file.
func kernelHasPidfs(t *testing.T) bool {
	t.Helper()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		t.Fatalf("fstatfs pidfd: %v", err)
	}
	return st.Type == pidFSMagic
}

func TestEBPFPidfdsAreNotUnrecordedOpens(t *testing.T) {
	pidfs := kernelHasPidfs(t)
	rc := ebpfRace(t, pidfdWitnessEnv, t.TempDir())
	if rc.ExitCode != 0 {
		t.Fatalf("tracee exit %d", rc.ExitCode)
	}
	assertWitness(t, rc, 0, true)
	d := rc.Summary.Diagnostics
	switch {
	case pidfs && d.OpenWitnessPidfs < pidfdWitnessN:
		t.Errorf("openWitnessPidfs = %d, want at least %d: the tracee's pidfds were not counted as pidfds",
			d.OpenWitnessPidfs, pidfdWitnessN)
	case !pidfs && d.OpenWitnessPidfs != 0:
		t.Errorf("openWitnessPidfs = %d on a kernel whose pidfds are not pidfs files", d.OpenWitnessPidfs)
	}
}
