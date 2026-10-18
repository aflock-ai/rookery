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
	"fmt"
	"path/filepath"
	"regexp"
	"sync/atomic"
)

// maxSnapshotBytes caps one caller file the daemon copies for a live tool.
// A larger file is refused, never truncated.
const maxSnapshotBytes int64 = 64 << 20

// snapshotter carries what a test varies, so no test mutates package state.
type snapshotter struct {
	maxBytes  int64
	daemonUID int
	hook      func(stage string) // a test acts at "looked", "pinned", "opened"
}

func (s *snapshotter) at(stage string) {
	if s.hook != nil {
		s.hook(stage)
	}
}

// PathRefusal is a caller path the daemon will not hand to a live tool.
type PathRefusal struct {
	Path string
	Why  string
}

func (e *PathRefusal) Error() string {
	return fmt.Sprintf("%q: %s", e.Path, e.Why)
}

func refusePath(path, format string, args ...any) error {
	return &PathRefusal{Path: path, Why: fmt.Sprintf(format, args...)}
}

var snapshotSeq atomic.Uint64

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// snapshotName is the copy's unique name, ending in the caller's base name
// (for commands that read a type from .json or .tar.gz), with no separator
// or comma, so it passes through a flag value unchanged.
func snapshotName(path string) string {
	return fmt.Sprintf("in-%d-%s", snapshotSeq.Add(1), unsafeName.ReplaceAllString(filepath.Base(path), "_"))
}
