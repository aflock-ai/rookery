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

package ebpf

import (
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// skipWithoutSysAdmin skips unless this process may unshare a mount namespace
// and mount debugfs: CAP_SYS_ADMIN in its effective set. Root alone is not
// that; a root container often lacks it (#16834).
func skipWithoutSysAdmin(t *testing.T) {
	t.Helper()
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		t.Skipf("capget: %v", err)
	}
	eff := uint64(data[1].Effective)<<32 | uint64(data[0].Effective)
	if eff&(1<<unix.CAP_SYS_ADMIN) == 0 {
		t.Skipf("needs CAP_SYS_ADMIN to mount debugfs (CapEff=%016x)", eff)
	}
}

// A container usually has no debugfs mounted, and a PREEMPT_DYNAMIC kernel's
// running mode is then unread: the capture assumed preemptible and declared
// every kprobe probe unmeasured on a voluntary Debian 12 kernel. Root can read
// it from a debugfs mounted in a mount namespace of one thread of its own,
// which nothing else sees: the same answer as the host's mounted debugfs.
func TestPreemptModeReadsThroughAPrivateDebugfs(t *testing.T) {
	skipWithoutSysAdmin(t)
	want, err := os.ReadFile("/sys/kernel/debug/sched/preempt")
	if err != nil {
		if config := readKernelConfig(); config != nil && config["CONFIG_PREEMPT_DYNAMIC"] != "y" {
			// No running mode exists: the private debugfs
			// has none either, and the decision never asks for one.
			if got := readPreemptModePrivateDebugfs(); got != "" {
				t.Fatalf("a kernel without PREEMPT_DYNAMIC reported sched/preempt %q", got)
			}
			return
		}
		t.Skipf("no mounted sched/preempt to compare with (%v): debugfs not mounted here", err)
	}
	got := readPreemptModePrivateDebugfs()
	if strings.TrimSpace(got) != strings.TrimSpace(string(want)) || parseDynamicPreempt(got) == "" {
		t.Fatalf("private debugfs read %q, the mounted one %q", got, want)
	}
	// The private mount stays private: no new mount is left in this process's view.
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mounts), "cilock-debugfs-") {
		t.Fatalf("the private debugfs mount leaked into the process's mount namespace:\n%s", mounts)
	}
}

// The thread that unshares must never be the main thread: Go parks a locked
// main thread instead of ending it, and as the thread group leader its
// namespace is the one /proc/self describes, so every later mount would be
// missing from the process's mountinfo. Many reads under one P put some of
// the goroutines on whatever thread is free, the main one included; the
// process's namespace must not move.
func TestPrivateDebugfsNeverMovesTheProcessNamespace(t *testing.T) {
	skipWithoutSysAdmin(t)
	before, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Skipf("no mount namespace link: %v", err)
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = readPreemptModePrivateDebugfs()
		}()
	}
	wg.Wait()
	after, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("the process's mount namespace moved from %s to %s: the main thread unshared and stayed", before, after)
	}
}
