// jade:ring local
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

// #15640: a hard link gives content a new name, and the name is what the build
// produced. The eBPF tracer records a successful link(2) or linkat(2) as a
// write of the new name, the way ptrace does (#15629): no byte count, hashed
// later from the file that survives. These drive recordEBPFFileOp; the
// kernel-side naming is covered by the end-to-end tests in
// ebpf_link_linux_test.go and the io-channel matrix's link-out leaf.

import (
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

func linkEvent(path string, mode uint32, kname uint32) ebpf.FileOpEvent {
	ev := ebpf.FileOpEvent{Op: ebpf.EVT_LINKAT, Path: path, Mode: mode, KName: kname}
	ev.PID, ev.TGID = 7, 7
	return ev
}

func writesOf(p *ptraceContext) []string {
	rec, ok := p.processes[7]
	if !ok || rec.FileOps == nil {
		return nil
	}
	var out []string
	for _, w := range rec.FileOps.Writes {
		out = append(out, w.Path)
	}
	return out
}

func TestRecordEBPFLinkIsAWriteOfTheNewName(t *testing.T) {
	p := newEBPFPctx()
	ev := linkEvent("/ext/output.bin", unix.S_IFREG|0o644, ebpf.KNamePath)
	recordEBPFFileOp(p, &ev)

	got := writesOf(p)
	if len(got) != 1 || got[0] != "/ext/output.bin" {
		t.Fatalf("writes = %v, want the link's new name", got)
	}
	if rec := p.processes[7]; len(rec.FileOps.Renames) != 0 || len(rec.FileOps.Deletes) != 0 {
		t.Fatalf("a link is a new name for content, not a move: renames %v, deletes %v", rec.FileOps.Renames, rec.FileOps.Deletes)
	}
	if p.ebpfNamesUnverified != 0 {
		t.Fatalf("unverified = %d for a name the kernel walked", p.ebpfNamesUnverified)
	}
}

// The same destination linked twice, or written and then linked, is one write.
func TestRecordEBPFLinkIsRecordedOnce(t *testing.T) {
	p := newEBPFPctx()
	for i := 0; i < 2; i++ {
		ev := linkEvent("/w/out", unix.S_IFREG|0o600, ebpf.KNamePath)
		recordEBPFFileOp(p, &ev)
	}
	if got := writesOf(p); len(got) != 1 {
		t.Fatalf("writes = %v, want one", got)
	}
}

// link(2) does not follow a symlink source, so the new name can be a symlink,
// a device or a FIFO: a name, not content the build produced. Recording it
// would have the product hash follow it to a file the build never wrote. The
// file's type comes from the kernel (the hook reads it off the dentry it links
// to), not from a stat made afterwards, which a swap would defeat.
func TestRecordEBPFLinkOfANonRegularFileIsNotAWrite(t *testing.T) {
	for name, mode := range map[string]uint32{
		"symlink":  unix.S_IFLNK | 0o777,
		"fifo":     unix.S_IFIFO | 0o644,
		"chardev":  unix.S_IFCHR | 0o666,
		"blockdev": unix.S_IFBLK | 0o660,
		"socket":   unix.S_IFSOCK | 0o755,
		"dir":      unix.S_IFDIR | 0o755,
		"unknown":  0, // the hook did not read the type
	} {
		t.Run(name, func(t *testing.T) {
			p := newEBPFPctx()
			ev := linkEvent("/w/alias", mode, ebpf.KNamePath)
			recordEBPFFileOp(p, &ev)
			if got := writesOf(p); len(got) != 0 {
				t.Fatalf("a link to a %s was recorded as a write: %v", name, got)
			}
		})
	}
}

// A name the kernel did not walk (the hook is not attached, its stash was
// full, the walk raced a rename) holds the string the tracee passed. Nothing
// binds that to the call, so it is counted unproven and not recorded.
func TestRecordEBPFLinkWithoutTheKernelsNameIsCountedAndNotRecorded(t *testing.T) {
	p := newEBPFPctx()
	ev := linkEvent("/w/from-the-tracee", unix.S_IFREG|0o644, 0)
	recordEBPFFileOp(p, &ev)
	if got := writesOf(p); len(got) != 0 {
		t.Fatalf("a name read out of the tracee's memory was recorded: %v", got)
	}
	if p.ebpfNamesUnverified != 1 {
		t.Fatalf("unverified = %d, want 1", p.ebpfNamesUnverified)
	}
}

func TestRecordEBPFLinkTheKernelRefusedRecordsNothing(t *testing.T) {
	p := newEBPFPctx()
	ev := linkEvent("/w/exists", unix.S_IFREG|0o644, ebpf.KNamePath)
	ev.Ret = -int32(unix.EEXIST)
	recordEBPFFileOp(p, &ev)
	if got := writesOf(p); len(got) != 0 {
		t.Fatalf("a link the kernel refused was recorded: %v", got)
	}
}
