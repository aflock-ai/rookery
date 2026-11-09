// jade:ring local
// Copyright 2026 TestifySec, Inc.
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
	"maps"
	"strings"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

const mountinfoFixture = `22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
23 28 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw
28 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
30 22 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw
31 28 0:5 / /dev rw,nosuid shared:2 - devtmpfs udev rw,size=4096k
40 28 0:30 / /work rw,relatime - overlay overlay rw,lowerdir=/a,upperdir=/b
`

// The kernel-generated filesystems are told apart by their device, from the
// mount table: proc, sysfs and cgroup. devtmpfs is not one of them (it holds
// device nodes, which the mode already excludes, and is a tmpfs), nor is an
// overlay or ext4 holding package files.
func TestPseudoFSDevs(t *testing.T) {
	got := parsePseudoFSDevs(strings.NewReader(mountinfoFixture))
	want := map[uint64]string{unix.Mkdev(0, 21): "sysfs", unix.Mkdev(0, 22): "proc", unix.Mkdev(0, 26): "cgroup2"}
	if !maps.Equal(got, want) {
		t.Fatalf("parsePseudoFSDevs = %v, want %v", got, want)
	}
}

// W1 2026-10-29: 103k unhashed opens in 80 traces were /proc and /sys files
// (cgroup, mountinfo, cpu.max, hpage_pmd_size) and 12k were directories and
// pipes that were gone before the hasher reached them. Neither is a file a
// package can install: they are recorded without making opens-unhashed, and
// a regular file on any other filesystem still does.
func TestNoFdOpenRecordEvent_NeverPackageFiles(t *testing.T) {
	pseudo := pseudoFSDevs{unix.Mkdev(0, 22): "proc"}
	gone := "/tmp/go-build1/b258"
	for _, tc := range []struct {
		name       string
		ev         ebpf.OpenatEvent
		recorded   bool
		wantReason string
	}{
		{"gone directory", ebpf.OpenatEvent{Path: gone, Mode: syscall.S_IFDIR | 0o755, Dev: unix.Mkdev(253, 1)}, false, ""},
		{"gone pipe", ebpf.OpenatEvent{Path: "/work/pipe:[1]", Mode: syscall.S_IFIFO | 0o600}, false, ""},
		{"procfs file", ebpf.OpenatEvent{Path: "/proc/4028/cgroup", Mode: syscall.S_IFREG | 0o444, Dev: unix.Mkdev(0, 22)}, true, reasonPseudoFS},
		{"gone regular file", ebpf.OpenatEvent{Path: "/work/x.lock", Mode: syscall.S_IFREG | 0o644, Dev: unix.Mkdev(253, 1)}, true, reasonFanotifyAuthoritative},
		// No kernel identity: the path alone decides, as before.
		{"no identity", ebpf.OpenatEvent{Path: "/proc/4028/cgroup"}, true, reasonFanotifyAuthoritative},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := tc.ev
			res, ok := noFdOpenRecordEvent(&ev, pseudo)
			if ok != tc.recorded {
				t.Fatalf("recorded = %v, want %v (%+v)", ok, tc.recorded, res)
			}
			if ok && !strings.HasPrefix(res.Reason, tc.wantReason) {
				t.Errorf("reason %q, want prefix %q", res.Reason, tc.wantReason)
			}
		})
	}
}

// A pseudo-filesystem open stays in processes[].unhashedOpens but is counted
// apart: opens-unhashed counts only the opens that may have read package
// bytes.
func TestCountUnhashedOpens(t *testing.T) {
	procs := []ProcessInfo{{UnhashedOpens: []UnhashedOpen{
		{Path: "/proc/1/cgroup", Reason: reasonPseudoFS + " (proc)"},
		{Path: "/work/x", Reason: reasonFanotifyAuthoritative + ": x"},
	}}, {UnhashedOpens: []UnhashedOpen{{Path: "/y", Reason: "hash failed"}}}}
	total, pseudo, _ := countUnhashedOpens(procs)
	if total != 2 || pseudo != 1 {
		t.Fatalf("countUnhashedOpens = %d, %d; want 2 counted, 1 pseudo-filesystem", total, pseudo)
	}
}

// A namespace descriptor (open("/proc/self/ns/user")) is an nsfs inode, which
// the kernel makes S_IFREG, and its kernel name is d_dname's "user:[N]", with
// no leading slash, so it was joined to the cwd and recorded as a regular file
// gone before the hasher reached it: buildah's ".../t1-make/user:[4026532381]"
// in training run main-1109, an opens-unhashed gap. nsfs is mounted nowhere a
// mount table shows (one internal mount), so its device is read from a
// namespace file of cilock's own, and a file on it is kernel-generated
// content, never a package file.
//
// From the attacker's side the device decides, never the name: a regular file
// named like a namespace on a real filesystem is still a file read, a gap
// until hashed.
func TestANamespaceDescriptorIsAPseudoFilesystemOpen(t *testing.T) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/user", &st); err != nil {
		t.Skipf("no user namespace file: %v", err)
	}
	pseudo := readPseudoFSDevs()
	if pseudo[st.Dev] != "nsfs" {
		t.Fatalf("readPseudoFSDevs()[%d] = %q, want nsfs (%v)", st.Dev, pseudo[st.Dev], pseudo)
	}
	for _, tc := range []struct {
		name       string
		ev         ebpf.OpenatEvent
		wantReason string
	}{
		{"nsfs descriptor", ebpf.OpenatEvent{Path: "/work/t1-make/user:[4026532381]", Mode: syscall.S_IFREG | 0o444, Dev: st.Dev}, reasonPseudoFS + " (nsfs)"},
		{"a file named like one on a real filesystem", ebpf.OpenatEvent{Path: "/work/t1-make/user:[4026532381]", Mode: syscall.S_IFREG | 0o644, Dev: unix.Mkdev(253, 1)}, reasonFanotifyAuthoritative},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := tc.ev
			res, ok := noFdOpenRecordEvent(&ev, pseudo)
			if !ok || !strings.HasPrefix(res.Reason, tc.wantReason) {
				t.Fatalf("noFdOpenRecordEvent = %+v, %v; want a record with reason prefix %q", res, ok, tc.wantReason)
			}
		})
	}
}
