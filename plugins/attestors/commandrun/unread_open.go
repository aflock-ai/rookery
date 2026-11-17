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

package commandrun

import "strings"

// An open nothing read through (UnhashedOpen.Unread). lld's unlinkAsync
// opens the previous output at its -o path for reading, unlinks the name and
// closes the descriptor on another thread, never reading it; its own output is
// renamed over the name, so the open is path-replaced (pathReplacedReason).
// The eBPF object reports each read-intent open released with no read,
// mapping, clone or ioctl through it by any task (unread_files in
// openat_kprobe.bpf.c, ebpf.SecUnread); the reports are kept only while every
// marking hook ran on every call (ebpf.Consumer.UnreadObserved). Not covered,
// and not the file's content: fstat's size and times, SEEK_DATA/SEEK_HOLE
// layout, extended attributes.

// unreadRelease is one open the kernel reported released unread: the thread
// that opened it, the open record's kernel time, and the file.
type unreadRelease struct {
	tid int
	ts  uint64
	id  fileID
}

// markUnreadOpens sets Unread on each path-replaced unhashed open whose
// process's every read-intent open of the path was released unread. released
// is empty unless the tracer observed every marking hook (see above), so with
// no observation nothing is marked. Only path-replaced opens carry it: any
// other reason (hash failed, a filesystem the tracer cannot hash) is about a
// file the trace has no digest of, which a release does not speak to.
//
// Each read open is matched by its own record (thread, kernel time, file), so
// another open of the same file is never taken for it. An open the tracer did
// not record cannot be matched or counted here; the trace refuses on it
// elsewhere (opens-unrecorded, the ring's drop gaps).
func markUnreadOpens(processes []ProcessInfo, released map[unreadRelease]bool) {
	if len(released) == 0 {
		return
	}
	for i := range processes {
		p := &processes[i]
		for j := range p.UnhashedOpens {
			u := &p.UnhashedOpens[j]
			if strings.HasPrefix(u.Reason, reasonPathReplaced) {
				u.Unread = p.releasedUnread(u.Path, released)
			}
		}
	}
}

// releasedUnread reports whether p opened path for reading at least once and
// every such open is in released.
func (p *ProcessInfo) releasedUnread(path string, released map[unreadRelease]bool) bool {
	reads := 0
	for _, o := range p.openOrder[path] {
		if !o.read {
			continue
		}
		if o.id.ino == 0 || !released[unreadRelease{tid: o.tid, ts: o.ts, id: o.id}] {
			return false
		}
		reads++
	}
	return reads > 0
}
