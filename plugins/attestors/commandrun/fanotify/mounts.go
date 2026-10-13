// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package fanotify

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// pseudoFilesystems hold no regular file a build reads as a material, so a
// mount of one is never marked.
var pseudoFilesystems = map[string]bool{
	"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true, "devpts": true,
	"devtmpfs": true, "mqueue": true, "debugfs": true, "tracefs": true,
	"securityfs": true, "pstore": true, "bpf": true, "configfs": true,
	"fusectl": true, "binfmt_misc": true, "autofs": true, "nsfs": true,
	"hugetlbfs": true, "rpc_pipefs": true, "efivarfs": true, "selinuxfs": true,
}

// MountPointsToMark returns, in mountinfo order and without duplicates, the
// mount point of every mount in a /proc/<tid>/mountinfo that can hold a file
// the build reads: every mount except the pseudo filesystems. Each gets its
// own FAN_MARK_MOUNT mark, which replaces the old FAN_MARK_FILESYSTEM marks
// on a fixed list of host paths.
func MountPointsToMark(mountinfo []byte) []string {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(mountinfo))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		// id parent major:minor root mountpoint opts [optional...] - fstype source superopts
		pre, post, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		fields, after := strings.Fields(pre), strings.Fields(post)
		if len(fields) < 5 || len(after) < 1 || pseudoFilesystems[after[0]] {
			continue
		}
		mp := unescapeMountinfo(fields[4])
		if !seen[mp] {
			seen[mp] = true
			out = append(out, mp)
		}
	}
	return out
}

// unescapeMountinfo undoes the kernel's octal escaping of space, tab,
// newline and backslash in a mountinfo path field.
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
