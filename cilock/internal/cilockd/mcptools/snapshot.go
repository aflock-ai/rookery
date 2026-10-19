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
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"time"
)

const (
	// maxSnapshotBytes caps one caller file the daemon copies for a live
	// tool. A larger file is refused, never truncated.
	maxSnapshotBytes int64 = 64 << 20
	// snapshotTimeout bounds one snapshot, so a path on a hung network or
	// FUSE mount, or a file that drips, costs one refused call instead of
	// a wedged daemon.
	snapshotTimeout = 10 * time.Second
	// maxPendingSnapshots bounds the snapshot workers alive at once,
	// abandoned ones included: a worker blocked on a hung mount holds its
	// slot, its thread and its descriptors until the call returns, so
	// repeated timeouts cannot exhaust the daemon.
	maxPendingSnapshots = 16
)

// snapshotSlots is shared by every Snapshot call in the process.
var snapshotSlots = make(chan struct{}, maxPendingSnapshots)

// snapshotter carries what a test varies, so no test mutates package state.
type snapshotter struct {
	maxBytes  int64
	daemonUID int
	timeout   time.Duration
	slots     chan struct{}      // one per live worker; a full channel refuses
	hook      func(stage string) // a test acts at "looked", "pinned", "opened", "abandoned"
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

type snapshotResult struct {
	dst string
	err error
}

// withDeadline runs one snapshot on its own goroutine and gives up on it at
// the deadline. Nothing can interrupt a blocked open or read, so the
// goroutine is abandoned, and whatever it copies after that is removed. The
// worker holds a slot until snap itself returns, so abandoned workers count
// against the limit and a call that finds no slot is refused at once.
func (s *snapshotter) withDeadline(ctx context.Context, path string, snap func() (string, error)) (string, error) {
	select {
	case s.slots <- struct{}{}:
	default:
		return "", refusePath(path, "could not be read: too many earlier reads are still pending")
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	done := make(chan snapshotResult, 1)
	go func() {
		dst, err := snap()
		<-s.slots
		done <- snapshotResult{dst, err}
	}()
	select {
	case r := <-done:
		return r.dst, r.err
	case <-ctx.Done():
		go func() {
			if r := <-done; r.dst != "" {
				_ = os.Remove(r.dst)
			}
			s.at("abandoned")
		}()
		return "", refusePath(path, "could not be read in time")
	}
}

var snapshotSeq atomic.Uint64

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// snapshotName is the copy's unique name, ending in the caller's base name
// (for commands that read a type from .json or .tar.gz), with no separator
// or comma, so it passes through a flag value unchanged.
func snapshotName(path string) string {
	return fmt.Sprintf("in-%d-%s", snapshotSeq.Add(1), unsafeName.ReplaceAllString(filepath.Base(path), "_"))
}
