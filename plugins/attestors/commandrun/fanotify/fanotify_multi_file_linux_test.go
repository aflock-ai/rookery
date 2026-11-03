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

package fanotify

import (
	"os"
	"path/filepath"
	"testing"
)

// A name read twice while another file was put under it (renameat2
// RENAME_EXCHANGE, a rename over a held file, unlink plus link) led to two
// files. The handler keeps one digest per name, so it reports the name: a
// process that read it may have read either file (tracecheck swap-identity).
func TestAPathThatLedToTwoFilesIsReported(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	swapped := filepath.Join(ws, "swapped")
	if err := os.WriteFile(swapped, []byte("first file"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.handleEvent(openPermEvent(t, swapped), h.seq.Add(1))
	other := filepath.Join(ws, "other")
	if err := os.WriteFile(other, []byte("second file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, swapped); err != nil {
		t.Fatal(err)
	}
	h.handleEvent(openPermEvent(t, swapped), h.seq.Add(1))

	same := filepath.Join(ws, "same")
	if err := os.WriteFile(same, []byte("one file"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.handleEvent(openPermEvent(t, same), h.seq.Add(1))
	h.handleEvent(openPermEvent(t, same), h.seq.Add(1))

	got := h.MultiFilePaths()
	if !got[swapped] {
		t.Fatalf("MultiFilePaths() = %v, want %s: two files were read under it", got, swapped)
	}
	if got[same] {
		t.Fatalf("MultiFilePaths() = %v: %s led to one file only", got, same)
	}
}

// The files the build swaps are files it wrote: each has a close-write, so the
// handler's written-path rules decide what its digest is. The name still led to
// two files, whatever those rules then keep (tracecheck swap-identity, where the
// first version of this test did not write the files and passed while the run
// reported nothing).
func TestAWrittenPathThatLedToTwoFilesIsReported(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	a, b := filepath.Join(ws, "a"), filepath.Join(ws, "b")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("bytes of "+filepath.Base(p)), 0o644); err != nil {
			t.Fatal(err)
		}
		h.handleEvent(openPermEvent(t, p), h.seq.Add(1)) // the writer's O_CREAT open
		h.handleEvent(closeWriteEvent(t, p, 1), h.seq.Add(1))
	}
	h.handleEvent(openPermEvent(t, a), h.seq.Add(1)) // the read before the exchange
	// RENAME_EXCHANGE, done here as two renames through a third name
	tmp := filepath.Join(ws, "t")
	for _, mv := range [][2]string{{a, tmp}, {b, a}, {tmp, b}} {
		if err := os.Rename(mv[0], mv[1]); err != nil {
			t.Fatal(err)
		}
	}
	h.handleEvent(openPermEvent(t, a), h.seq.Add(1)) // the read after it: b's file
	if !h.MultiFilePaths()[a] {
		t.Fatalf("MultiFilePaths() = %v, want %s: two written files were read under it", h.MultiFilePaths(), a)
	}
}

// An inode number can be reused under one name (rm out; create out), and only
// the birth time tells the two files apart. The handler reports such a name
// apart from MultiFilePaths: an identity of dev and ino alone (its own digest
// identity, an eBPF open without a generation) cannot say which file it is.
// Reuse is seen even when the name also led to another number in between.
func TestAReusedInodeNumberIsReported(t *testing.T) {
	h := &Handler{}
	old, other, nw := fileID{dev: 1, ino: 42, btimeSec: 1}, fileID{dev: 1, ino: 43, btimeSec: 1}, fileID{dev: 1, ino: 42, btimeSec: 2}
	for _, id := range []fileID{old, other, nw} {
		h.noteOpenFile("/w/out", id)
	}
	h.noteOpenFile("/w/replaced", old)
	h.noteOpenFile("/w/replaced", other)
	h.noteOpenFile("/w/same", old)
	h.noteOpenFile("/w/same", old)
	got := h.ReusedInodePaths()
	if !got["/w/out"] || got["/w/replaced"] || got["/w/same"] {
		t.Fatalf("ReusedInodePaths() = %v, want /w/out only", got)
	}
	if !h.MultiFilePaths()["/w/out"] {
		t.Fatalf("MultiFilePaths() = %v, want /w/out", h.MultiFilePaths())
	}
}

// Past the MaxDigests cap a path's open-time identities go untracked, and the
// handler can no longer say which names led to two files or reused a number:
// it says so (IdentityTrackingOverflowed) rather than report an incomplete set
// as if it were complete. noteOpenFile runs before the skip rule, so skipped
// paths can fill the cap before a path that is later digested.
func TestIdentityTrackingPastTheCapIsReportedAsOverflow(t *testing.T) {
	h := &Handler{MaxDigests: 1}
	h.noteOpenFile("/w/skipped", fileID{dev: 1, ino: 7, btimeSec: 1})
	if h.IdentityTrackingOverflowed() {
		t.Fatal("overflow reported under the cap")
	}
	h.noteOpenFile("/w/out", fileID{dev: 1, ino: 42, btimeSec: 1})
	h.noteOpenFile("/w/out", fileID{dev: 1, ino: 42, btimeSec: 2})
	if h.ReusedInodePaths()["/w/out"] {
		t.Fatal("the untracked path's reuse was reported: the test no longer covers the cap")
	}
	if !h.IdentityTrackingOverflowed() {
		t.Fatal("a path went untracked past the cap and no overflow was reported")
	}
}

// A number reused across names (/a deleted, its number given to /b) is
// reported by number: no one path led to two files under it, so
// ReusedInodePaths cannot say so, and a dev/ino identity of /b's file is still
// ambiguous.
func TestANumberReusedAcrossNamesIsReported(t *testing.T) {
	h := &Handler{}
	h.noteOpenFile("/w/a", fileID{dev: 1, ino: 42, btimeSec: 1})
	h.noteOpenFile("/w/b", fileID{dev: 1, ino: 42, btimeSec: 2})
	h.noteOpenFile("/w/c", fileID{dev: 1, ino: 43, btimeSec: 1})
	if got := h.ReusedInodeNumbers(); !got[[2]uint64{1, 42}] || got[[2]uint64{1, 43}] {
		t.Fatalf("ReusedInodeNumbers() = %v, want {1 42} only", got)
	}
	if got := h.ReusedInodePaths(); len(got) != 0 {
		t.Fatalf("ReusedInodePaths() = %v, want none: no one name led to two files", got)
	}
}

// The identities kept per path are bounded in all, not per path: one name
// replaced over and over cannot grow the handler without limit. Past the
// bound the handler says it stopped tracking.
func TestIdentitiesUnderOneReplacedNameAreBounded(t *testing.T) {
	h := &Handler{MaxDigests: 4}
	for ino := uint64(1); ino <= 10; ino++ {
		h.noteOpenFile("/w/out", fileID{dev: 1, ino: ino, btimeSec: 1})
	}
	if n := len(h.openNumbers["/w/out"]); n > 4 {
		t.Fatalf("%d identities kept for one name, want at most MaxDigests (4)", n)
	}
	if len(h.numberFirst) > 4 {
		t.Fatalf("%d numbers kept, want at most MaxDigests (4)", len(h.numberFirst))
	}
	if !h.IdentityTrackingOverflowed() {
		t.Fatal("identities went untracked past the bound and no overflow was reported")
	}
}
