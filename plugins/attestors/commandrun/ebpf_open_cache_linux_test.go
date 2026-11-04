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

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The value space of a write's descriptor against the opens the trace saw:
// the (task, fd) pair's last open is the file, is another file (the number
// reused after a close, or dup2'd over), or is absent (another thread, a
// child after fork or exec, a dup to a new number); crossed with whether the
// kernel read an identity behind the descriptor, and whether the file was
// ever opened under the trace. A name comes from the pair only when it
// opened the written file; otherwise from the file's own open, by identity;
// otherwise there is none here and the identity still goes on the record.
func TestEBPFWriteIsNamedByTheFileBehindTheDescriptor(t *testing.T) {
	const tid, other = 7, 8
	hosts := &ebpf.OpenatEvent{PID: tid, TGID: tid, FD: 5, Flags: unix.O_RDONLY, Path: "/etc/hosts", Dev: 2049, Ino: 11, Gen: 1}
	bundle := &ebpf.OpenatEvent{PID: tid, TGID: tid, FD: 6, Flags: unix.O_WRONLY | unix.O_CREAT, Path: "/wd/jctl.cosign.bundle", Dev: 2049, Ino: 42, Gen: 3}
	write := func(pid uint32, fd int32, dev, ino uint64, gen uint32) *ebpf.WriteEvent {
		return &ebpf.WriteEvent{EventHeader: ebpf.EventHeader{PID: pid, TGID: tid}, FD: fd, Bytes: 10151, Dev: dev, Ino: ino, Gen: gen}
	}
	bundleID := fileID{dev: 2049, ino: 42, gen: 3}
	for _, c := range []struct {
		name     string
		opens    []*ebpf.OpenatEvent
		ev       *ebpf.WriteEvent
		wantPath string
		wantID   fileID
	}{
		{"the pair's last open is the file", []*ebpf.OpenatEvent{bundle}, write(tid, 6, 2049, 42, 3), "/wd/jctl.cosign.bundle", bundleID},
		{"number reused: hosts closed, the bundle reopened on 5", []*ebpf.OpenatEvent{hosts, {PID: tid, TGID: tid, FD: 5, Flags: unix.O_WRONLY, Path: "/wd/jctl.cosign.bundle", Dev: 2049, Ino: 42, Gen: 3}}, write(tid, 5, 2049, 42, 3), "/wd/jctl.cosign.bundle", bundleID},
		{"dup2 over the reader: the pair says hosts, the kernel says the bundle", []*ebpf.OpenatEvent{hosts, bundle}, write(tid, 5, 2049, 42, 3), "/wd/jctl.cosign.bundle", bundleID},
		{"another thread writes the fd it never opened", []*ebpf.OpenatEvent{bundle}, write(other, 6, 2049, 42, 3), "/wd/jctl.cosign.bundle", bundleID},
		{"dup to a new number", []*ebpf.OpenatEvent{bundle}, write(tid, 100, 2049, 42, 3), "/wd/jctl.cosign.bundle", bundleID},
		{"a child after fork writes the inherited fd", []*ebpf.OpenatEvent{bundle}, write(other, 6, 2049, 42, 3), "/wd/jctl.cosign.bundle", bundleID},
		{"the pair says hosts and the file was never opened under the trace", []*ebpf.OpenatEvent{hosts}, write(tid, 5, 2049, 77, 1), "", fileID{dev: 2049, ino: 77, gen: 1}},
		{"a file unlinked and made again: same number, another generation", []*ebpf.OpenatEvent{bundle}, write(tid, 6, 2049, 42, 4), "", fileID{dev: 2049, ino: 42, gen: 4}},
		{"no opens at all, identity read", nil, write(tid, 6, 2049, 42, 3), "", bundleID},
		{"no opens at all, no identity", nil, write(tid, 6, 0, 0, 0), "", fileID{}},
		{"no identity read: the pair's last open names it, unproven", []*ebpf.OpenatEvent{bundle}, write(tid, 6, 0, 0, 0), "/wd/jctl.cosign.bundle", fileID{}},
		{"a refused open (fd < 0) is no open", []*ebpf.OpenatEvent{{PID: tid, TGID: tid, FD: -2, Path: "/wd/jctl.cosign.bundle", Dev: 2049, Ino: 42, Gen: 3}}, write(tid, 6, 2049, 42, 3), "", bundleID},
	} {
		t.Run(c.name, func(t *testing.T) {
			opens := newEBPFOpenCache()
			for _, o := range c.opens {
				opens.noteOpen(o)
			}
			path, id := opens.writeTarget(c.ev)
			require.Equal(t, c.wantPath, path)
			require.Equal(t, c.wantID, id)
		})
	}
}

// The identity the kernel read goes on the write record, so the coalesced
// companion files it with the open's intent as one (path, file) and a policy
// that reads writes[].path reads the file written. A write the kernel could
// not identify carries none.
func TestEBPFWriteRecordCarriesTheIdentityTheKernelRead(t *testing.T) {
	pctx := newEBPFPctx()
	hdr := ebpf.EventHeader{PID: 7, TGID: 7}
	recordEBPFWrite(pctx, &ebpf.WriteEvent{EventHeader: hdr, FD: 6, Bytes: 100}, "/wd/out", fileID{dev: 2049, ino: 42, gen: 3})
	recordEBPFWrite(pctx, &ebpf.WriteEvent{EventHeader: hdr, FD: 6, Bytes: 5}, "/wd/out", fileID{})
	ws := pctx.processes[7].FileOps.Writes
	require.Len(t, ws, 2)
	require.Equal(t, fileID{dev: 2049, ino: 42}, fileID{dev: ws[0].dev, ino: ws[0].ino})
	require.Equal(t, fileID{}, fileID{dev: ws[1].dev, ino: ws[1].ino})
}

// A write the trace saw no open of is named from /proc/<pid>/fd/<fd>, read
// after the event. That name is taken only when it still is the file the
// kernel read behind the descriptor: the number may have been closed and
// reused by then. Without an identity to check it is taken as before.
func TestEBPFProcFallbackNamesOnlyTheFileTheKernelRead(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "out"))
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	require.NoError(t, err)
	id, ok := fileIDOf(info)
	require.True(t, ok)
	hdr := ebpf.EventHeader{PID: uint32(os.Getpid()), TGID: uint32(os.Getpid())} //nolint:gosec // G115: a pid fits
	for _, c := range []struct {
		name string
		id   fileID
		want []string
	}{
		{"the descriptor still holds the file the kernel read", id, []string{f.Name()}},
		{"the descriptor now holds another file", fileID{dev: id.dev, ino: id.ino + 1}, nil},
		{"no identity read: the name is taken as before", fileID{}, []string{f.Name()}},
	} {
		t.Run(c.name, func(t *testing.T) {
			pctx := newEBPFPctx()
			recordEBPFWrite(pctx, &ebpf.WriteEvent{EventHeader: hdr, FD: int32(f.Fd()), Bytes: 4}, "", c.id) //nolint:gosec // G115: an fd fits
			require.Equal(t, c.want, writesOfPid(pctx, os.Getpid()))
		})
	}
}

func writesOfPid(p *ptraceContext, pid int) []string {
	rec, ok := p.processes[pid]
	if !ok || rec.FileOps == nil {
		return nil
	}
	var out []string
	for _, w := range rec.FileOps.Writes {
		out = append(out, w.Path)
	}
	return out
}

// A write on a stdio descriptor is a file write when the kernel read a
// regular file behind it (`cmd > out`, a shell's `>&N` of an inherited
// descriptor), as ptrace records it; a stdio descriptor the kernel did not
// identify, or a pipe, is the usual noise.
func TestEBPFStdioWriteIsAFileWriteOnlyToARegularFile(t *testing.T) {
	hdr := ebpf.EventHeader{PID: 7, TGID: 7}
	for _, c := range []struct {
		name string
		mode uint32
		want []string
	}{
		{"regular file behind fd 1", unix.S_IFREG | 0o644, []string{"/wd/out"}},
		{"unidentified fd 1", 0, nil},
		{"pipe behind fd 1", unix.S_IFIFO | 0o600, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			pctx := newEBPFPctx()
			recordEBPFWrite(pctx, &ebpf.WriteEvent{EventHeader: hdr, FD: 1, Bytes: 32, Mode: c.mode}, "/wd/out", fileID{dev: 2049, ino: 42})
			require.Equal(t, c.want, writesOfPid(pctx, 7))
		})
	}
}

// A write to a socket, pipe or device is not a file write whatever the
// descriptor's number last opened; an unread mode is not known to be one.
func TestEBPFWriteToANonRegularFileIsNotAFileWrite(t *testing.T) {
	for mode, regular := range map[uint32]bool{
		0:                     true,
		unix.S_IFREG | 0o600:  true,
		unix.S_IFSOCK | 0o777: false,
		unix.S_IFIFO | 0o600:  false,
		unix.S_IFCHR | 0o666:  false,
		unix.S_IFBLK | 0o660:  false,
		unix.S_IFDIR | 0o755:  false,
		unix.S_IFLNK | 0o777:  false,
	} {
		require.Equal(t, regular, (&ebpf.WriteEvent{Mode: mode}).IsRegularFile(), "mode %o", mode)
	}
}
