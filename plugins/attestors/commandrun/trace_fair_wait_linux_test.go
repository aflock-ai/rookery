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

// Adobe 64-CPU stall: a Maven build under the ptrace backend made no progress.
// A JVM on 64 CPUs runs 43 G1 GC workers, each looping on 1 ms timed futex
// waits, so the tracer is saturated with stops from the newest threads.
// wait4(-1) returns the first pending report in the kernel's list of the
// tracer's tracees, which lists the newest tracee first, so the oldest threads
// (here the VM thread, which wakes the workers) were never served and the GC
// never finished. These tests reproduce the shape without a JVM.

package commandrun

import (
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// starveEnv makes this test binary, run as a tracee, behave like the JVM: a
// thread created early (the VM thread) makes a fixed number of syscalls while
// newer threads (the GC workers) make syscalls without pause.
//
// The VM thread is not the leader on purpose: the root process is the tracer's
// own child, and wait4 considers its children before its tracees, so the root
// leader is always served and never starves.
const starveEnv = "COMMANDRUN_TEST_STARVE_THE_OLD_THREAD"

func init() {
	if os.Getenv(starveEnv) != "" {
		os.Exit(starveTheOldThread())
	}
}

// starveSpinners is enough busy threads to saturate one tracer on any host.
func starveSpinners() int {
	return min(max(2*runtime.NumCPU(), 16), 48)
}

func starveTheOldThread() int {
	stop := make(chan struct{})
	done := make(chan struct{})
	started := make(chan struct{})
	spinners := starveSpinners()
	// The old thread, created first, so it sits last in the tracer's list.
	go func() {
		runtime.LockOSThread()
		close(started)
		// Let every spinner reach its loop before this thread needs the tracer.
		time.Sleep(300 * time.Millisecond)
		for range 300 {
			_, _ = unix.Open("/nonexistent/old-thread", unix.O_RDONLY, 0)
		}
		close(done)
	}()
	<-started
	for range spinners {
		go func() {
			runtime.LockOSThread()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// An openat that fails: it stops the tracee at entry and exit
				// whether or not the tracer filters syscalls.
				_, _ = unix.Open("/nonexistent/spin", unix.O_RDONLY, 0)
			}
		}()
	}
	<-done
	close(stop)
	return 0
}

func TestPtraceServesTheOldestThreadWhileNewerOnesSaturateTheTracer(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	t.Setenv(starveEnv, "1")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err, timedOut := runAutoTracedWithin(t, t.TempDir(), []string{self}, 30*time.Second)
	if timedOut {
		t.Fatalf("the old thread was not served in 30s while %d newer threads made syscalls without pause: the tracer starved it", starveSpinners())
	}
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	t.Logf("finished in %s", time.Since(start))
}
