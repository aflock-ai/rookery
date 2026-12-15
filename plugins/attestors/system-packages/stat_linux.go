// Copyright 2026 The Witness Contributors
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

package systempackages

import (
	"os"
	"syscall"
)

// fileStat is the identity of the file behind fi: device, inode, size, and the modify and change times in
// nanoseconds. Userspace can set mtime (utimes) but not ctime, and dpkg replaces its status file by rename, so an
// update and a rollback between two reads leave a different inode or ctime even when the bytes are equal again.
func fileStat(fi os.FileInfo) *FileStat {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return &FileStat{
		Device:  uint64(st.Dev), //nolint:unconvert // Dev is uint32 on some linux architectures
		Inode:   uint64(st.Ino), //nolint:unconvert // Ino is uint32 on some linux architectures
		Size:    st.Size,
		MtimeNs: st.Mtim.Nano(),
		CtimeNs: st.Ctim.Nano(),
	}
}
