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

package ebpf

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// kernelTracingPreemption reads the running kernel's answer. A variable so a
// test can fake the kernel.
var kernelTracingPreemption = func() TracingPreemption {
	switch os.Getenv(tracingPreemptEnv) {
	case "1":
		return TracingPreemption{Preemptible: true, Reason: tracingPreemptEnv + "=1", Mode: "forced"}
	case "0":
		return TracingPreemption{Preemptible: false, Reason: tracingPreemptEnv + "=0", Mode: "forced"}
	}
	return kernelPreemptionFact()
}

// kernelPreemptionFact is the running kernel's own answer, never the one a
// test forced: what the coverage records, and what decides whether kprobe
// skips go uncounted. A variable so a test can fake the kernel.
var kernelPreemptionFact = func() TracingPreemption {
	cmdline, _ := os.ReadFile("/proc/cmdline")
	config := readKernelConfig()
	// Only a PREEMPT_DYNAMIC kernel has a running mode (sched/preempt), and
	// only its decision reads one: elsewhere no debugfs is mounted for it.
	mode := ""
	if config["CONFIG_PREEMPT_DYNAMIC"] == "y" {
		mode = readPreemptMode()
	}
	return decideTracingPreemption(config, parseDynamicPreempt(mode), string(cmdline))
}

// readPreemptMode is sched/preempt from the mounted debugfs, or, where none is
// mounted (a container, usually), from one mounted privately; "" when neither
// can be read.
func readPreemptMode() string {
	if b, err := os.ReadFile("/sys/kernel/debug/sched/preempt"); err == nil {
		return string(b)
	}
	return readPreemptModePrivateDebugfs()
}

// readPreemptModePrivateDebugfs mounts debugfs in a mount namespace of one
// thread of its own and reads sched/preempt there, so nothing else in the
// process or on the host sees the mount. The thread stays locked: when its
// goroutine returns, Go ends the thread and the namespace with it. Without
// CAP_SYS_ADMIN, or with no debugfs in the kernel, it answers "".
//
// Never on the main thread: Go does not end it, it parks it, and it is the
// thread group leader, so the process's /proc/self (mountinfo, ns/mnt) would
// describe the private namespace from then on, where no later mount appears
// (ubuntu2204's kernel matrix: 49 ptrace path and FUSE tests failed so).
func readPreemptModePrivateDebugfs() string {
	out := make(chan string, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the namespace must die with the thread
		mode := ""
		defer func() { out <- mode }()
		if unix.Gettid() == unix.Getpid() {
			// This goroutine holds the main thread while it waits, so the
			// retry runs on another; the main thread is then given back.
			mode = readPreemptModePrivateDebugfs()
			runtime.UnlockOSThread()
			return
		}
		// Unsharing and mounting take CAP_SYS_ADMIN; under file capabilities
		// they run on this thread only, which dies with the namespace.
		privileged(func() {
			if unix.Unshare(unix.CLONE_NEWNS) != nil {
				return
			}
			if unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "") != nil {
				return
			}
			dir, err := os.MkdirTemp("", "cilock-debugfs-")
			if err != nil {
				return
			}
			defer func() { _ = os.Remove(dir) }()
			if unix.Mount("debugfs", dir, "debugfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC|unix.MS_RDONLY, "") != nil {
				return
			}
			defer func() { _ = unix.Unmount(dir, unix.MNT_DETACH) }()
			if b, err := os.ReadFile(filepath.Join(dir, "sched", "preempt")); err == nil {
				mode = string(b)
			}
		})
	}()
	return <-out
}

// KernelTracingPreemption is the running kernel's answer.
func KernelTracingPreemption() TracingPreemption { return kernelTracingPreemption() }

// CaptureTracingPreemption is the answer the capture chooses its hooks by
// (capturePreemption): Preemptible means the twins replace the trampoline
// and tracepoint programs that have one.
func CaptureTracingPreemption() TracingPreemption {
	return capturePreemption(kernelTracingPreemption(), probeMissedFromLinkInfo())
}

// readKernelConfig is the running kernel's .config from /proc/config.gz or
// /boot/config-<release>, or nil.
func readKernelConfig() map[string]string {
	if b, err := os.ReadFile("/proc/config.gz"); err == nil {
		if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			if text, err := io.ReadAll(io.LimitReader(zr, 16<<20)); err == nil {
				return parseKernelConfig(string(text))
			}
		}
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return nil
	}
	b, err := os.ReadFile("/boot/config-" + unix.ByteSliceToString(u.Release[:]))
	if err != nil {
		return nil
	}
	return parseKernelConfig(string(b))
}
