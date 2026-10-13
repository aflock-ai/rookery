// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package fanotify

import (
	"reflect"
	"testing"
)

// A mountinfo as a container sees it: overlay root, a bind-mounted file, a
// tmpfs with a space in its mount point, and the pseudo filesystems.
const fakeMountinfo = `22 1 0:21 / / rw,relatime shared:1 - overlay overlay rw,lowerdir=/l,upperdir=/u
23 22 0:22 / /proc rw,nosuid shared:2 - proc proc rw
24 22 0:23 / /sys ro,nosuid shared:3 - sysfs sysfs ro
25 24 0:24 / /sys/fs/cgroup ro - cgroup2 cgroup rw
26 22 0:25 / /dev rw,nosuid - tmpfs tmpfs rw,mode=755
27 26 0:26 / /dev/pts rw - devpts devpts rw
28 26 0:27 / /dev/mqueue rw - mqueue mqueue rw
29 26 0:28 / /dev/shm rw - tmpfs shm rw
30 22 8:1 /etc/resolv.conf /etc/resolv.conf rw - ext4 /dev/sda1 rw
31 22 0:29 / /work\040dir rw - tmpfs tmpfs rw
32 22 8:1 /home /home rw - ext4 /dev/sda1 rw
33 23 0:30 / /proc/sys/fs/binfmt_misc rw - binfmt_misc binfmt_misc rw
34 22 0:31 / /run/user/1000 rw - fuse.sshfs host:/ rw
35 22 8:1 /home /home rw - ext4 /dev/sda1 rw
garbage line without separator
`

// Every mount that can hold a regular file the build reads is selected, so a
// read through it reaches fanotify; pseudo filesystems are not, and nothing is
// listed twice.
func TestMountPointsToMark(t *testing.T) {
	got := MountPointsToMark([]byte(fakeMountinfo))
	want := []string{"/", "/dev", "/dev/shm", "/etc/resolv.conf", "/work dir", "/home", "/run/user/1000"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MountPointsToMark =\n %q\nwant\n %q", got, want)
	}
}

func TestMountPointsToMarkEmpty(t *testing.T) {
	if got := MountPointsToMark(nil); len(got) != 0 {
		t.Fatalf("empty mountinfo selected %q", got)
	}
}
