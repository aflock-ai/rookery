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
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The ptrace tracer hashes a file the build opened, and a file can be served
// by a process of the build itself: rootless podman and buildah run
// fuse-overlayfs under the traced command. Reading such a file needs the FUSE
// server to answer, and the server's own syscalls stop for the tracer. So the
// thread that serves ptrace stops must never be the one reading the file:
// if it is, it waits for the server, which waits for it, and the build never
// finishes.

const (
	fuseTracerEnv = "COMMANDRUN_FUSE_TRACER_DIR"
	fuseServerEnv = "COMMANDRUN_FUSE_SERVER_DIR"
	fuseFDEnv     = "COMMANDRUN_FUSE_FD"
	// fuseTracerPIDEnv names the tracer's process to the server, which then
	// never answers it (fuseServe).
	fuseTracerPIDEnv = "COMMANDRUN_FUSE_TRACER_PID"
	// fuseInlineHashEnv makes the re-executed tracer hash inline
	// (hashInlineForTest), the path a hash takes past parkMaxInflight.
	fuseInlineHashEnv = "COMMANDRUN_FUSE_INLINE_HASH"
	// fuseUntracedEnv runs the scenario without the tracer: the control that
	// shows the FUSE server and the reader finish on their own.
	fuseUntracedEnv = "COMMANDRUN_FUSE_UNTRACED"
)

func TestPtraceHashOfAFileATraceeServesNeverDeadlocks(t *testing.T) {
	if dir := os.Getenv(fuseServerEnv); dir != "" {
		runFuseTracee(t, dir)
		return
	}
	if dir := os.Getenv(fuseTracerEnv); dir != "" {
		hashInlineForTest = os.Getenv(fuseInlineHashEnv) != ""
		forceEBPFUnavailable(t)
		t.Setenv(EnvVarTraceMode, "")
		t.Setenv(EnvVarFanotify, "off")
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		// The mount is made here, untraced: fusermount3 is setuid, and the
		// kernel runs a setuid program under ptrace without its privilege.
		// The traced server inherits the /dev/fuse descriptor (no CLOEXEC).
		mnt := filepath.Join(dir, "mnt")
		fd, err := fuseMount(mnt)
		if err != nil {
			t.Fatal(err)
		}
		defer fuseUnmount(mnt)
		t.Setenv(fuseServerEnv, dir)
		t.Setenv(fuseTracerPIDEnv, strconv.Itoa(os.Getpid()))
		t.Setenv(fuseFDEnv, strconv.Itoa(fd))
		// Once the server holds the descriptor, let go of this one. The
		// server's is then the last, so its death aborts the connection,
		// which ends any request still waiting on it: one this process's
		// stop thread sent waits uninterruptibly once the server has read
		// it, and would keep this process, and the test, alive forever.
		go func() {
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for range 6000 {
				if _, err := os.Stat(filepath.Join(dir, "serving")); err == nil {
					_ = unix.Close(fd)
					return
				}
				<-tick.C
			}
		}()
		argv := []string{self, "-test.run=^TestPtraceHashOfAFileATraceeServesNeverDeadlocks$", "-test.count=1"}
		if os.Getenv(fuseUntracedEnv) != "" {
			// The control: the same program, untraced, finishes.
			if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil { //nolint:gosec // re-exec of this test binary
				t.Fatalf("untraced FUSE server: %v\n%s", err, out)
			}
			return
		}
		// The workspace is beside the mount, not above it: cilock walks the
		// workspace before the build starts, and a walk into the mount would
		// wait for a server that is not running yet.
		work := filepath.Join(dir, "work")
		if err := os.Mkdir(work, 0o755); err != nil {
			t.Fatal(err)
		}
		rc, err := runAutoTraced(t, work, argv)
		if err != nil {
			t.Fatalf("traced FUSE server: %v", err)
		}
		// The served file was not read, and the trace says so: an unhashed
		// open naming it, never a silent drop.
		served := filepath.Join(mnt, "f")
		for _, proc := range rc.Processes {
			for _, u := range proc.UnhashedOpens {
				if u.Path == served && u.Reason == reasonUserspaceFS {
					return
				}
			}
		}
		t.Fatalf("no unhashed open of %s with reason %q in the trace", served, reasonUserspaceFS)
	}
	if unix.Access("/dev/fuse", unix.R_OK|unix.W_OK) != nil {
		t.Skip("no usable /dev/fuse")
	}
	if _, err := exec.LookPath("fusermount3"); err != nil && os.Geteuid() != 0 {
		t.Skip("no fusermount3, and not root to mount FUSE directly")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Every way the tracer can come to hash on its stop-serving thread:
	// parked, the default, and inline, as a hash past parkMaxInflight runs.
	for _, mode := range []string{"untraced", "parked", "inline"} {
		t.Run("hash="+mode, func(t *testing.T) {
			dir := t.TempDir()
			mnt := filepath.Join(dir, "mnt")
			if err := os.Mkdir(mnt, 0o755); err != nil {
				t.Fatal(err)
			}
			tracer := exec.Command(self, "-test.run=^TestPtraceHashOfAFileATraceeServesNeverDeadlocks$", "-test.count=1", "-test.v") //nolint:gosec // re-exec of this test binary
			inline := ""                                                                                                             // set for every child, so an inherited value never picks the path
			if mode == "inline" {
				inline = "1"
			}
			tracer.Env = append(os.Environ(), fuseTracerEnv+"="+dir, fuseInlineHashEnv+"="+inline)
			if mode == "untraced" {
				tracer.Env = append(tracer.Env, fuseUntracedEnv+"=1")
			}
			tracer.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			var out strings.Builder
			tracer.Stdout, tracer.Stderr = &out, &out
			if err := tracer.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- tracer.Wait() }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("tracer: %v\n%s", err, out.String())
				}
			case <-time.After(60 * time.Second):
				// Where everyone waits: the tracer's threads and its tracees.
				ps, _ := exec.Command("ps", "-eL", "-o", "pgid,ppid,pid,tid,stat,wchan:32,comm").CombinedOutput()
				for _, line := range strings.Split(string(ps), "\n") {
					if f := strings.Fields(line); len(f) > 6 && (f[6] == "cat" || strings.HasPrefix(f[6], "commandrun")) &&
						!strings.HasPrefix(f[5], "futex") {
						out.WriteString("\n" + line)
					}
				}
				// Abort the connection (root), then kill: the server's death
				// aborts it otherwise. Either ends a request the tracer waits
				// on, so the tracer can exit and no mount is left wedged.
				if conn, ok := fuseConnection(mnt); ok {
					_ = os.WriteFile(filepath.Join("/sys/fs/fuse/connections", conn, "abort"), []byte("1"), 0o200) //nolint:gosec // G306: a sysfs control file
				}
				_ = unix.Kill(-tracer.Process.Pid, unix.SIGKILL)
				select {
				case <-done:
				case <-time.After(30 * time.Second):
					out.WriteString("\n(the tracer did not exit 30s after SIGKILL and an abort)")
				}
				fuseUnmount(mnt)
				t.Fatalf("the traced build never finished: the tracer read a file a tracee serves on the thread that serves the tracee's stops\n%s", out.String())
			}
			got, err := os.ReadFile(filepath.Join(dir, "out")) //nolint:gosec // test temp file
			if err != nil || string(got) != "served bytes\nserved bytes\n" {
				t.Fatalf("the traced cat read %q (%v), want the served bytes", got, err)
			}
		})
	}
}

// runFuseTracee is the traced program: it serves dir/mnt/f and dir/mnt/d/f
// from dir/backing on the inherited /dev/fuse descriptor, reads both with cat
// (the opens the tracer hashes) and unlinks two nested names (the walk the
// tracer runs). The tracer's process unmounts.
func runFuseTracee(t *testing.T, dir string) {
	backing := filepath.Join(dir, "backing")
	if err := os.WriteFile(backing, []byte("served bytes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mnt := filepath.Join(dir, "mnt")
	fd, err := strconv.Atoi(os.Getenv(fuseFDEnv))
	if err != nil {
		t.Fatal(err)
	}
	tracer, _ := strconv.Atoi(os.Getenv(fuseTracerPIDEnv))
	go func() { _ = fuseServe(fd, backing, tracer) }()
	if err := os.WriteFile(filepath.Join(dir, "serving"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// One file by its absolute name, and the nested one relative to a cwd
	// outside the mount, which the tracer resolves by walking the name.
	cat := exec.Command("cat", filepath.Join(mnt, "f"), "mnt/d/f") //nolint:gosec // test path
	cat.Dir = dir
	outFile, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	cat.Stdout = outFile
	catErr := cat.Run()
	_ = outFile.Close()
	if catErr != nil {
		t.Fatalf("cat: %v", catErr)
	}
	// An unlink is walked on the stop thread (walkAtPath): a nested name the
	// server does not have, and one it has but will not unlink (ENOSYS).
	// Only finishing matters.
	for _, name := range []string{"mnt/d/missing", "mnt/d/f"} {
		rm := exec.Command("rm", "-f", name) //nolint:gosec // test path
		rm.Dir = dir
		_ = rm.Run()
	}
	// An unlink of, and a rename onto, the mount point itself: the parent is
	// not served, the name is. The tracer must not look the name up (to see
	// which file the call would free) by asking the server. Both fail
	// (EISDIR, EBUSY); only finishing matters.
	_ = unix.Unlink(mnt)
	spare := filepath.Join(dir, "spare")
	if err := os.WriteFile(spare, nil, 0o600); err == nil {
		_ = unix.Rename(spare, mnt)
	}
}

// fuseUnmount detaches the mount at dir, lazily: a hung server must not keep
// the test from cleaning up.
func fuseUnmount(dir string) {
	if os.Geteuid() == 0 {
		_ = unix.Unmount(dir, unix.MNT_DETACH)
		return
	}
	_ = exec.Command("fusermount3", "-u", "-z", dir).Run() //nolint:gosec // test path
}
