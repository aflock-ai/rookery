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

package mcptools

import (
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// pinNoLinks takes an O_PATH handle on path, refusing a symlink or a /proc
// magic link in any component (openat2, Linux 5.6+). O_PATH opens nothing:
// no FIFO or device open runs, so what it pins can be checked first. Where
// openat2 is missing the pin fails and the path is refused.
func pinNoLinks(path string) (int, error) {
	return unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
}

// readPinned opens the inode a checked O_PATH handle pins, for reading,
// through its /proc/self/fd entry: that inode, never the path again.
func readPinned(pin int) (int, error) {
	return unix.Open("/proc/self/fd/"+strconv.Itoa(pin), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
}

// fdPath is the path the kernel holds for an open descriptor: the target of
// its /proc/self/fd magic link.
func fdPath(fd int) (string, error) {
	return os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
}
