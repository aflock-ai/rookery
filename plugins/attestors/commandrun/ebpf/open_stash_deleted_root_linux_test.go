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

package ebpf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const deletedRootHelperEnv = "CILOCK_EBPF_TEST_DELETED_ROOT_DIR"

// TestDeletedRootHelperProcess chroots into <dir>/root, has that directory
// removed under it, and opens "/": the task's root is then an unlinked
// dentry, which d_path names "/ (deleted)".
func TestDeletedRootHelperProcess(t *testing.T) {
	dir := os.Getenv(deletedRootHelperEnv)
	if dir == "" {
		// Not a skip: the kernel matrix fails every skip it has no
		// allowlist entry for, and run directly this has nothing to do.
		return
	}
	os.Exit(deletedRootHelper(dir))
}

func deletedRootHelper(dir string) int {
	parent, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 2
	}
	if err := unix.Chroot(filepath.Join(dir, "root")); err != nil {
		return 3
	}
	if err := unix.Chdir("/"); err != nil {
		return 4
	}
	if err := unix.Unlinkat(parent, "root", unix.AT_REMOVEDIR); err != nil {
		return 5
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 6
	}
	_ = unix.Close(fd)
	return 0
}

// An open of a task root that was removed is named as d_path names it,
// "/ (deleted)", whichever program stashes the name: bpf_d_path in the
// fentry, or the kname walk in the kprobe a preemptible kernel uses, which
// must not take the walk's root shortcut as a live name (review of #16610).
func TestOpenOfADeletedRootIsNamedAsDPathNamesIt(t *testing.T) {
	if os.Getenv(deletedRootHelperEnv) != "" {
		return
	}
	c := openForTest(t)
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "root"), 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestDeletedRootHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), deletedRootHelperEnv+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
	pid := uint32(cmd.Process.Pid)

	got := make(chan *Event, 1024)
	go func() {
		defer close(got)
		for {
			ev, err := c.Read()
			if err != nil {
				return
			}
			got <- ev
		}
	}()
	deadline := time.After(10 * time.Second)
	var seen []string
	for {
		select {
		case ev, ok := <-got:
			if !ok {
				t.Fatalf("event stream ended; the helper's directory opens: %q", seen)
			}
			o := ev.Openat
			if o == nil || o.TGID != pid || o.Flags&unix.O_DIRECTORY == 0 || o.FD < 0 {
				continue
			}
			seen = append(seen, o.Path)
			if strings.HasPrefix(o.Path, "/ ") || o.Path == "/" {
				if o.Path != "/ (deleted)" {
					t.Fatalf("the open of the removed root is named %q, want %q", o.Path, "/ (deleted)")
				}
				return
			}
		case <-deadline:
			t.Fatalf("no open of / by the helper within 10s; its directory opens: %q", seen)
		}
	}
}
