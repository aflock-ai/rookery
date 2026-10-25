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
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// A file-backed mmap whose descriptor the tracer cannot name (a dup2'd fd,
// one inherited from before the trace) is a read the record cannot place:
// its SyscallEvent has no Path. Each one is counted, so a verifier can tell
// "no mmap read" from "an mmap read of something unnamed" (#15576).
func TestAnMmapOfAnUnnamedFileIsCounted(t *testing.T) {
	pctx := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
	mmap := func(fd uint64) *ebpf.SecurityEvent {
		return &ebpf.SecurityEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, SyscallNr: 116, Args: [4]uint64{1, 2, fd}}
	}
	recordEBPFSecurity(pctx, mmap(77), fdResolvedPaths{})
	recordEBPFSecurity(pctx, mmap(3), fdResolvedPaths{Primary: "/w/named"})
	if pctx.ebpfMmapsUnnamed != 1 {
		t.Fatalf("ebpfMmapsUnnamed = %d, want 1 (only the mmap with no path)", pctx.ebpfMmapsUnnamed)
	}
	if got := len(pctx.processes[7].SyscallEvents); got != 2 {
		t.Fatalf("recorded %d mmap events, want both", got)
	}
}
