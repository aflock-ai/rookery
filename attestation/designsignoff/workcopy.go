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

package designsignoff

import (
	"io"
	"os"
	"strings"
)

// beforeWorkingCopyOpen is a test seam: it is called with each component's
// repo-relative prefix just before the walk opens it.
var beforeWorkingCopyOpen = func(string) {}

// WorkingCopy reads path under root without following a symlink in any
// component, and refuses anything but a regular file, so the bytes returned
// are the file an editor shows at path. Every component is opened relative
// to its parent's descriptor with no-follow (openNoFollow), never looked up
// by path a second time: a check by path, os.Root's included (it confines a
// symlink to the root but follows it), can be raced between any two steps.
// The last open does not block, so a FIFO is refused rather than waited on.
// A missing or oversized working copy cannot equal a blob of at most
// MaxDocBytes, so it is reported as differing.
func WorkingCopy(root, path string) ([]byte, error) {
	for _, c := range strings.Split(path, "/") {
		if c == "" || c == "." || c == ".." {
			return nil, Refuse(CodeBadPath, "path %q has an empty, '.' or '..' component", path)
		}
	}
	f, err := openNoFollow(root, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, Refuse(CodeGit, "stat working copy of %q: %v", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, Refuse(CodeNotRegularFile, "working copy of %q is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxDocBytes+1))
	if err != nil {
		return nil, Refuse(CodeGit, "read working copy of %q: %v", path, err)
	}
	if len(data) > MaxDocBytes {
		return nil, Refuse(CodeDirtyWorkingCopy, "the working copy of %q exceeds %d bytes, so it differs from the blob", path, MaxDocBytes)
	}
	return data, nil
}

// fileHandle is the opened working copy.
type fileHandle = *os.File

// fileFromFD hands an open descriptor to os, named for error messages.
func fileFromFD(fd int, path string) fileHandle { return os.NewFile(uintptr(fd), path) }
