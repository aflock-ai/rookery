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
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// #15640: with fanotify on, the eBPF hasher leaves an open with no captured
// fd to fanotify. It used to drop the open outright when the file was gone by
// the time the hasher reached it, so a read through a hard link removed before
// exit was neither a material nor a gap, while eBPF alone counted it
// (opens-unhashed). A gone file is now recorded like a present one: the merge
// promotes it when fanotify hashed the file, and otherwise it stays counted.

func TestNoFdOpenDeferral(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "input.bin")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(dir, "output.bin.alias")

	if _, ok := noFdOpenRecord(dir); ok {
		t.Error("a directory open was recorded; it is not a file the build read")
	}
	res, ok := noFdOpenRecord(file)
	if !ok || res.Path != file || res.Status == ebpf.TOCTOUStable {
		t.Errorf("a present regular file was not left to fanotify: %+v %v", res, ok)
	}
	res, ok = noFdOpenRecord(gone)
	if !ok || res.Path != gone || res.Status == ebpf.TOCTOUStable {
		t.Fatalf("a file gone before the hasher reached it was dropped, not recorded: %+v %v", res, ok)
	}
}

func TestGoneOpenStaysCountedUnlessFanotifyHashedIt(t *testing.T) {
	const gone = "/ws/output.bin.alias"
	for _, tc := range []struct {
		name      string
		fan       map[string][32]byte
		wantCount int
	}{
		{"fanotify hashed it", map[string][32]byte{gone: {7}}, 0},
		{"fanotify did not", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pctx := newDigestTestContext(t)
			ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: gone}
			res, ok := noFdOpenRecord(gone)
			if !ok {
				t.Fatal("gone open not recorded")
			}
			recordEBPFOpenat(pctx, ev, res)
			procs := pctx.procInfoArray()
			mergeFanotifyDigests(procs, tc.fan, nil)
			if n := len(procs[0].UnhashedOpens); n != tc.wantCount {
				t.Fatalf("unhashed opens after the merge = %d, want %d: %+v", n, tc.wantCount, procs[0].UnhashedOpens)
			}
			if tc.wantCount == 0 && procs[0].OpenedFiles[gone] == nil {
				t.Fatal("fanotify hashed the file but the open has no digest after the merge")
			}
		})
	}
}
