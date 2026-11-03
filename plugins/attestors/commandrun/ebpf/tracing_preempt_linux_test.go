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
	"strings"
	"testing"
)

// A container usually has no debugfs mounted, and a PREEMPT_DYNAMIC kernel's
// running mode is then unread: the capture assumed preemptible and declared
// every kprobe probe unmeasured on a voluntary Debian 12 kernel. Root can read
// it from a debugfs mounted in a mount namespace of one thread of its own,
// which nothing else sees: the same answer as the host's mounted debugfs.
func TestPreemptModeReadsThroughAPrivateDebugfs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: mounting debugfs")
	}
	want, err := os.ReadFile("/sys/kernel/debug/sched/preempt")
	if err != nil {
		t.Skipf("no mounted sched/preempt to compare with (%v): kernel without PREEMPT_DYNAMIC, or debugfs not mounted here", err)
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
