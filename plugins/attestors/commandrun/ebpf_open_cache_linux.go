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

import "github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"

// pidFdKey is a descriptor as one task holds it. Keyed by the TASK id, never
// the tgid, although records are filed by tgid: threads of one process need
// not share an fd table (a thread that calls unshare(CLONE_FILES) keeps its
// tgid), so a tgid key would let one thread's fd 3 name another thread's
// file (#13338 review).
type pidFdKey struct {
	PID uint32
	FD  int32
}

type openInfo struct {
	Path string
	EV   *ebpf.OpenatEvent
}

// ebpfOpenCache is every open the trace saw, so later events are named even
// when the process exits before dispatch and /proc/<pid>/fd/<fd> is gone.
//
// byFD is the last open on a (task, fd) pair. It is never invalidated: the
// tracer sees no close, dup2 or F_DUPFD, and a thread that did not open the
// descriptor (one the goroutine moved to, a child after fork or exec) is
// not in it at all. So it names a write only when the kernel's identity of
// the written file agrees with it (writeTarget). byInode names every file
// the trace saw opened by identity, whichever task opened it, which is what
// a write through a dup'd, inherited or thread-crossed descriptor needs,
// and what an mmap event, which carries the mapped inode, is named by
// through a dup2'd or reused fd (#15576).
type ebpfOpenCache struct {
	byFD    map[pidFdKey]*openInfo
	byInode map[ebpfInode]string
}

func newEBPFOpenCache() *ebpfOpenCache {
	return &ebpfOpenCache{byFD: map[pidFdKey]*openInfo{}, byInode: map[ebpfInode]string{}}
}

// noteOpen records a successful open under its (task, fd) and its inode. fd
// < 0 is an open the kernel refused; nothing was opened. A reopen of the
// same (task, fd) overwrites the prior entry.
func (c *ebpfOpenCache) noteOpen(ev *ebpf.OpenatEvent) {
	if ev.FD < 0 {
		return
	}
	c.byFD[pidFdKey{PID: ev.PID, FD: ev.FD}] = &openInfo{Path: ev.Path, EV: ev}
	if ev.Ino != 0 && ev.Path != "" {
		c.byInode[ebpfInode{dev: ev.Dev, ino: ev.Ino, gen: ev.Gen}] = ev.Path
	}
}

// writeTarget names the file a write went to, and its identity as the kernel
// read it behind the descriptor at the write's entry.
//
// With an identity, the (task, fd) pair's last open names the write only
// when it opened that very file; otherwise the file is looked up by identity
// among every open the trace saw. A descriptor the kernel could not read
// (zero identity) is named by the pair's last open, as before, with no
// identity on the record. An empty path is a file the trace saw no open of;
// the caller may still name it from /proc.
func (c *ebpfOpenCache) writeTarget(ev *ebpf.WriteEvent) (string, fileID) {
	last := c.byFD[pidFdKey{PID: ev.PID, FD: ev.FD}]
	if ev.Ino == 0 {
		if last != nil {
			return last.Path, fileID{}
		}
		return "", fileID{}
	}
	id := fileID{dev: ev.Dev, ino: ev.Ino, gen: ev.Gen}
	if last != nil && last.EV != nil && last.EV.Dev == ev.Dev && last.EV.Ino == ev.Ino && last.EV.Gen == ev.Gen {
		return last.Path, id
	}
	return c.byInode[ebpfInode{dev: ev.Dev, ino: ev.Ino, gen: ev.Gen}], id
}
