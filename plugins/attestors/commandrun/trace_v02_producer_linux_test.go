// jade:ring local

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

//go:build linux

package commandrun

import (
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// splitWrites signs rc's trace as the coalesced companion and returns each
// process's write records as [dev, ino, calls, bytes] rows.
func splitWrites(t *testing.T, rc *CommandRun) [][]uint64 {
	t.Helper()
	rc.traceSplitThreshold = 1
	require.NoError(t, rc.splitTraceIfLarge())
	require.NotNil(t, rc.traceOut)
	require.Equal(t, attestation.TraceCompanionTypeV02, rc.Companions()[0].Type())
	body := marshalled(t, rc.Companions()[0])
	_, err := decodeSkeleton(t, marshalled(t, rc)).HydrateTrace(body)
	require.NoError(t, err)
	var doc struct {
		Processes []struct {
			FileOps struct {
				Writes [][5]uint64 `json:"writes"`
			} `json:"fileOps"`
		} `json:"processes"`
	}
	require.NoError(t, json.Unmarshal(body, &doc))
	out := make([][]uint64, len(doc.Processes))
	for i, p := range doc.Processes {
		for _, w := range p.FileOps.Writes {
			out[i] = append(out[i], w[1], w[2], w[3], w[4])
		}
	}
	return out
}

func runOf(pctx *ptraceContext, pids ...int) *CommandRun {
	rc := New(WithCommand([]string{"make"}))
	for _, pid := range pids {
		p := pctx.processes[pid]
		p.ProcessID = pid
		rc.Processes = append(rc.Processes, *p)
	}
	return rc
}

// ptrace: the identity is the descriptor pinned at the write's entry and
// checked at its exit, so it is signed with the bytes.
func TestSplitTraceSignsThePtraceWrittenFilesIdentity(t *testing.T) {
	pctx := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
	pctx.recordFDWrite(8, "/out/c", fileID{dev: 2049, ino: 40}, 5)
	pctx.recordFDWrite(8, "/out/c", fileID{dev: 2049, ino: 40}, 0)
	pctx.recordFDWrite(8, "/out/c", fileID{dev: 2049, ino: 41}, 3) // replaced under the name
	require.Equal(t, [][]uint64{{2049, 40, 2, 5, 2049, 41, 1, 3}}, splitWrites(t, runOf(pctx, 8)))
}

// eBPF: a write is named through the (pid, fd) cache of the open that made
// the descriptor, which a dup2 onto that number does not update. The cached
// open's inode is the wrong file then, so a write record carries no identity
// at all; only the write-intent record, taken from the open event itself,
// names a file.
func TestEBPFWriteThroughAReplacedDescriptorSignsNoIdentity(t *testing.T) {
	pctx := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
	hdr := ebpf.EventHeader{PID: 7, TGID: 7}
	open := &ebpf.OpenatEvent{PID: 7, TGID: 7, FD: 5, Flags: unix.O_WRONLY | unix.O_CREAT, Path: "/out/a", Dev: 2049, Ino: 31}
	addEBPFWriteIntentLocked(pctx.getProcInfo(7), open)
	// fd 5 is dup2'd onto another file and the kernel read no identity
	// behind it (ino 0), so the pair's last open names the write and the
	// record carries no identity. With an identity the write is named by
	// the file instead (TestEBPFWriteIsNamedByTheFileBehindTheDescriptor).
	for range 3 {
		recordEBPFWrite(pctx, &ebpf.WriteEvent{EventHeader: hdr, FD: 5, Bytes: 100}, "/out/a", fileID{})
	}
	require.Equal(t, [][]uint64{{2049, 31, 1, 0, 0, 0, 3, 300}}, splitWrites(t, runOf(pctx, 7)),
		"the open's identity stays on the intent; the writes through the cached fd name no inode")
}

// A path unlinked and made again is another file: its write intent is a new
// record, on both backends, even with no write syscall after it.
func TestWriteIntentForARecreatedPathIsItsOwnRecord(t *testing.T) {
	fo := &FileActivity{}
	recordWriteOnce(fo, "/out/x", fileID{dev: 2049, ino: 50})
	recordWriteOnce(fo, "/out/x", fileID{dev: 2049, ino: 50})
	recordWriteOnce(fo, "/out/x", fileID{dev: 2049, ino: 51})
	require.Len(t, fo.Writes, 2)
	require.Equal(t, uint64(51), fo.Writes[1].ino)

	proc := &ProcessInfo{}
	for _, ino := range []uint64{60, 60, 61} {
		addEBPFWriteIntentLocked(proc, &ebpf.OpenatEvent{FD: 3, Flags: unix.O_WRONLY | unix.O_CREAT | unix.O_TRUNC, Path: "/out/y", Dev: 2049, Ino: ino})
	}
	require.Len(t, proc.FileOps.Writes, 2)
	require.Equal(t, uint64(61), proc.FileOps.Writes[1].ino)
}

// A task gone before its write's exit stop never had its descriptor checked
// against the pin, so its write is recorded with no identity, never the
// pinned file's.
func TestUnprovenPendingWriteSignsNoIdentity(t *testing.T) {
	pctx := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
	pctx.pendingWrites = map[int]pendingWrite{9: {fd: 4, path: "/out/p", pin: -1, id: fileID{dev: 2049, ino: 70}}}
	pctx.flushPendingWrite(9)
	require.Equal(t, [][]uint64{{0, 0, 1, 0}}, splitWrites(t, runOf(pctx, 9)))
}
