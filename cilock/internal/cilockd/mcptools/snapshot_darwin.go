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
	"bytes"
	"unsafe"

	"golang.org/x/sys/unix"
)

// pinNoLinks opens path, refusing a symlink anywhere (O_NOFOLLOW_ANY).
func pinNoLinks(path string) (int, error) {
	return unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW_ANY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
}

// readPinned is a second descriptor on the already-open pin.
func readPinned(pin int) (int, error) { return unix.Dup(pin) }

// fdPath is the path the kernel holds for an open descriptor (fcntl
// F_GETPATH), in the file system's own case and normalisation, so a path
// spelled any other way is refused rather than accepted.
func fdPath(fd int) (string, error) {
	buf := make([]byte, unix.PathMax)
	// #nosec G103 -- F_GETPATH writes at most MAXPATHLEN bytes into buf
	if _, _, e := unix.Syscall(unix.SYS_FCNTL, uintptr(fd), unix.F_GETPATH, uintptr(unsafe.Pointer(&buf[0]))); e != 0 {
		return "", e
	}
	if i := bytes.IndexByte(buf, 0); i >= 0 {
		buf = buf[:i]
	}
	return string(buf), nil
}
