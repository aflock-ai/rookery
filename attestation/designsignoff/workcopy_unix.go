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

//go:build !windows

package designsignoff

import (
	"errors"
	"strings"

	"golang.org/x/sys/unix"
)

// openNoFollow opens root, then each component of path with openat relative
// to the descriptor of the one before, O_NOFOLLOW throughout: a symlink at
// any component is refused (ELOOP), never followed, and a component swapped
// after it was opened no longer matters, because nothing is looked up by
// path again. The final open is O_NONBLOCK, so a FIFO opens without waiting
// for a writer and the caller's fstat refuses it.
func openNoFollow(root, path string) (_ fileHandle, err error) {
	dir, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, Refuse(CodeGit, "open the work tree: %v", err)
	}
	defer func() { _ = unix.Close(dir) }()
	parts := strings.Split(path, "/")
	for i, name := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if last {
			flags |= unix.O_NONBLOCK
		} else {
			flags |= unix.O_DIRECTORY
		}
		beforeWorkingCopyOpen(prefix)
		fd, err := unix.Openat(dir, name, flags, 0)
		if err != nil {
			return nil, openRefusal(dir, name, prefix, path, err)
		}
		if last {
			return fileFromFD(fd, path), nil
		}
		_ = unix.Close(dir)
		dir = fd
	}
	return nil, Refuse(CodeBadPath, "path %q is empty", path)
}

// openRefusal names why opening component name under dir failed. A symlink
// is reported as ELOOP or, with O_DIRECTORY on Linux, ENOTDIR, so both are
// classified by an Fstatat that does not follow. The open already failed, so
// this lookup only chooses which refusal to report.
func openRefusal(dir int, name, prefix, path string, openErr error) error {
	if errors.Is(openErr, unix.ENOENT) {
		return Refuse(CodeDirtyWorkingCopy, "the working copy of %q is missing", path)
	}
	if !errors.Is(openErr, unix.ELOOP) && !errors.Is(openErr, unix.ENOTDIR) {
		return Refuse(CodeGit, "open working copy component %q: %v", prefix, openErr)
	}
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return Refuse(CodeGit, "open working copy component %q: %v", prefix, openErr)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return Refuse(CodePathSymlink, "working copy component %q is a symlink", prefix)
	}
	if errors.Is(openErr, unix.ENOTDIR) {
		// A file where a directory is needed: nothing is at path.
		return Refuse(CodeDirtyWorkingCopy, "the working copy of %q is missing", path)
	}
	return Refuse(CodeGit, "open working copy component %q: %v", prefix, openErr)
}
