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
	"fmt"
	"os"
	"sort"
	"strconv"

	"golang.org/x/sys/unix"
)

// inheritedFiles lists the regular files the build will inherit open from
// cilock: every descriptor above stdio without close-on-exec (os/exec replaces
// 0-2 with the child's own stdio), as "path (fd N, mode)". A read or write
// through one of them makes no open for any tracer or for fanotify to see, so
// the trace records it as a coverage gap that names each file (#15638). Called
// immediately before the build starts.
func inheritedFiles() []string {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return []string{fmt.Sprintf("(descriptors unreadable: %v)", err)}
	}
	var fds []int
	for _, e := range ents {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			fds = append(fds, fd)
		}
	}
	sort.Ints(fds)
	var out []string
	for _, fd := range fds {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC != 0 {
			continue // closed since the listing (the listing's own fd), or not inherited
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			continue
		}
		path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		if err != nil {
			path = "(unnamed)"
		}
		mode := "read"
		if fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); err == nil {
			switch fl & unix.O_ACCMODE {
			case unix.O_WRONLY:
				mode = "write"
			case unix.O_RDWR:
				mode = "read-write"
			}
		}
		out = append(out, fmt.Sprintf("%s (fd %d, %s)", path, fd, mode))
	}
	return out
}
