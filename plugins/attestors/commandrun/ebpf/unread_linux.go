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

package ebpf

import "slices"

// SecUnread is CILOCK_SEC_UNREAD: a traced task's read-intent open was
// released (its last reference dropped, __fput) and no task read, mapped,
// cloned from or ioctl'd it through that open (unread_files in
// openat_kprobe.bpf.c). Args[0] is the opening thread's id and Args[2] the
// kernel time of the open's own record (OpenatEvent.TimestampNs); Dev, Gen
// and Args[3] name the file. The header names the task that dropped the last
// reference, which may be another.
const SecUnread = 119

// unreadCloneHook is the program that marks a FICLONE source: from 6.8
// remap_verify_area no longer asks security_file_permission.
const unreadCloneHook = "fexit_vfs_clone_file_range"

// UnreadObserved reports whether every hook that marks an open as read ran
// on every call, so a SecUnread report is evidence, and if not, why. The
// marks are set in the born ledger's permission and ioctl hooks (their health
// is the ledger's mode), in kprobe/vm_mmap_pgoff and in the clone write hook;
// any probe that skipped a run, or whose skips cannot be read, voids it. A
// missed open or release hook loses a report, never forges one, so neither is
// required here.
func (c *Consumer) UnreadObserved() (bool, string) {
	switch {
	case c == nil:
		return false, "no eBPF consumer"
	case c.unreadFiles == nil:
		return false, "the loaded object tracks no unread opens"
	case !c.mmapViaVM:
		return false, "kprobe/vm_mmap_pgoff not attached"
	case !slices.Contains(c.wroteHooks, unreadCloneHook):
		return false, unreadCloneHook + " not attached"
	}
	if w := c.WritersCapture(); w.Mode != WritersModeBornLedger {
		return false, "born ledger off: " + w.Reason
	}
	m := c.ProbesMissed()
	if m.Missed != 0 || m.ReturnsUnmeasured != 0 || m.EntriesUnmeasured != 0 || m.KprobeSkipsUncounted {
		return false, "a probe skipped runs, or its skips are not measured"
	}
	return true, ""
}
