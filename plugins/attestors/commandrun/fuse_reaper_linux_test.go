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
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// A test FUSE mount outlives a run killed mid-test unless something outside
// the run unmounts it. That is the reaper: a copy of this test binary in a
// session of its own, started at the first mount, which reads the mount
// directories this process will use from a pipe, each ended by a NUL (a
// directory name can hold a newline, a NUL never). The pipe ends when this
// process does, however it ends (cleanup, panic, timeout, SIGKILL), and the
// reaper then unmounts each of those directories still holding a
// fuse.cilocktest mount. It touches no other mount, another run's included.

// fuseReaperEnv marks the reaper's process.
const fuseReaperEnv = "CILOCK_TEST_FUSE_REAPER"

var fuseReaper struct {
	once sync.Once
	w    *os.File
	err  error
}

// runFuseReaperIfAsked is TestMain's first step: in the reaper it reaps
// and exits, and anywhere else it returns.
func runFuseReaperIfAsked() {
	if os.Getenv(fuseReaperEnv) != "1" {
		return
	}
	for _, d := range reaperDirs(os.Stdin) {
		if fuseMountedAt(d) {
			fuseUnmount(d)
		}
	}
	os.Exit(0)
}

// reapOnExit hands dir to this process's reaper, starting it first. Called
// before dir is mounted, so no mount exists the reaper was not told about.
func reapOnExit(dir string) error {
	fuseReaper.once.Do(func() {
		self, err := os.Executable()
		if err != nil {
			fuseReaper.err = err
			return
		}
		r, w, err := os.Pipe()
		if err != nil {
			fuseReaper.err = err
			return
		}
		cmd := exec.Command(self) //nolint:gosec // re-exec of this test binary
		cmd.Env = append(os.Environ(), fuseReaperEnv+"=1")
		cmd.Stdin = r
		// Its own session: a kill of this run's process group spares it.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		err = cmd.Start()
		_ = r.Close()
		if err != nil {
			_ = w.Close()
			fuseReaper.err = err
			return
		}
		go func() { _ = cmd.Wait() }()
		fuseReaper.w = w
	})
	if fuseReaper.err != nil {
		return fuseReaper.err
	}
	_, err := fuseReaper.w.WriteString(dir + "\x00")
	return err
}

// reaperDirs reads the NUL-ended directories reapOnExit wrote. A last one
// cut short (the writer died mid-write) is dropped: no mount was made there.
func reaperDirs(r io.Reader) []string {
	b, _ := io.ReadAll(r)
	dirs := strings.Split(string(b), "\x00")
	return dirs[:len(dirs)-1]
}

// A directory name can hold a newline (a TMPDIR that does): the reaper reads
// it whole.
func TestReaperDirsKeepANewlineInAName(t *testing.T) {
	got := reaperDirs(strings.NewReader("/tmp/a\nb\x00/tmp/c\x00/tmp/cut"))
	if want := []string{"/tmp/a\nb", "/tmp/c"}; !slices.Equal(got, want) {
		t.Fatalf("reaperDirs = %q, want %q", got, want)
	}
}

// fuseMountedAt reports whether this namespace has a test FUSE mount
// (fuse.cilocktest) at dir.
func fuseMountedAt(dir string) bool {
	raw, _ := os.ReadFile("/proc/self/mountinfo")
	for _, l := range strings.Split(string(raw), "\n") {
		f := strings.Fields(l)
		for i := range f {
			if f[i] == "-" && i+1 < len(f) && len(f) > 4 && unescapeMountinfo(f[4]) == dir && f[i+1] == "fuse.cilocktest" {
				return true
			}
		}
	}
	return false
}

// fuseKilledChildEnv names the directory TestAKilledRunLeavesNoFUSEMount's
// child mounts on before it is killed.
const fuseKilledChildEnv = "CILOCK_TEST_FUSE_KILLED_CHILD"

// A run killed mid-test (SIGKILL, or go test's timeout, which exits without
// running a cleanup) never reaches t.Cleanup, and its FUSE mount outlived it:
// 22 were left on one host in a day (#24676). The child here mounts, says so
// and is killed; its mount must be gone soon after.
func TestAKilledRunLeavesNoFUSEMount(t *testing.T) {
	if dir := os.Getenv(fuseKilledChildEnv); dir != "" {
		mountFuse(t, dir)
		fmt.Println("mounted")
		for {
			time.Sleep(time.Hour)
		}
	}
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(self, "-test.run=^TestAKilledRunLeavesNoFUSEMount$", "-test.count=1", "-test.timeout=2m") //nolint:gosec // re-exec of this test binary
	child.Env = append(os.Environ(), fuseKilledChildEnv+"="+mnt)
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	mounted := make(chan bool, 1)
	var readErr error // set before the send on mounted
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if sc.Text() == "mounted" {
				mounted <- true
				return
			}
		}
		readErr = sc.Err()
		mounted <- false
	}()
	select {
	case ok := <-mounted:
		if !ok {
			_ = child.Process.Kill()
			_ = child.Wait()
			t.Fatalf("the child exited without mounting (read error: %v)", readErr)
		}
	case <-time.After(fuseDeadline):
		_ = child.Process.Kill()
		_ = child.Wait()
		t.Fatal("the child did not mount in time")
	}
	if !fuseMountedAt(mnt) {
		_ = child.Process.Kill()
		_ = child.Wait()
		t.Fatalf("the child said mounted, but no fuse.cilocktest mount is at %s", mnt)
	}
	_ = child.Process.Kill()
	_ = child.Wait()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if !fuseMountedAt(mnt) {
			return
		}
	}
	fuseUnmount(mnt)
	t.Fatalf("the SIGKILLed child's FUSE mount at %s outlived it", mnt)
}
