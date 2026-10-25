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
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// git checkout writes a work-tree file (O_CREAT|O_EXCL), a later git command
// reads it back (the racy-clean refresh), and a checkout after that unlinks it
// and creates a new file under the same name. The read saw the first file's
// bytes, so the path is a material with that content (commandrun README,
// "4-way file classification"). Two things lost it. The new file's
// O_CREAT|O_EXCL open is a FAN_OPEN_PERM like any other, and its empty digest
// took the path's one slot from the read; the new file's close-write then
// dropped that empty digest, correctly, and left nothing. Without the create
// open, the close-write dropped the first file's digest by name, and the
// harvest's re-hash of the name found the new bytes. On tracebench-1 a traced
// checkout loop lost 985 of the 9000 work-tree files git read every run, and
// 2360 of 5107 in a run where git's own reads varied.

// replaceFile is git's unlink and O_CREAT|O_EXCL: a new file under the same
// name, whose create open the handler sees (and hashes empty) before the
// content is written and closed.
//
// The old file is held open until the test ends. Unlinked and closed, its
// inode number can go straight to the new file, and a test creates both
// within one timestamp tick, so the two would share a birth time and be one
// fileID (seen on a mint worker). git's files live far longer than a tick.
func replaceFile(t *testing.T, h *Handler, path string, content string) {
	t.Helper()
	old, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = old.Close() })
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	h.handleEvent(openPermEvent(t, path), h.seq.Add(1))
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	h.handleEvent(closeWriteEvent(t, path, 1), h.seq.Add(1))
}

// The read is answered before the reader can go on to replace the file, so
// its permission event is always handled first; the close-writes around it
// are notifications a worker may handle in either order.
func TestReplacedFile_TheOldFilesReadStands(t *testing.T) {
	want := sha256.Sum256([]byte("old content"))
	for _, oldCloseFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("old-close-handled-first=%v", oldCloseFirst), func(t *testing.T) {
			ws := t.TempDir()
			h := newWrittenTestHandler(t, ws)
			p := filepath.Join(ws, "d00", "f0010.txt")
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("old content"), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, ok := fdFileIDOf(t, p); !ok {
				t.Skip("this filesystem reports no birth time; files are tracked by path only")
			}
			// The first file was written by the build and closed, then read.
			oldClose, oldCloseSeq := closeWriteEvent(t, p, 1), h.seq.Add(1)
			if oldCloseFirst {
				h.handleEvent(oldClose, oldCloseSeq)
			}
			h.handleEvent(openPermEvent(t, p), h.seq.Add(1))
			replaceFile(t, h, p, "new content")
			if !oldCloseFirst {
				h.handleEvent(oldClose, oldCloseSeq)
			}
			if got, ok := h.Digests()[p]; !ok || got != want {
				t.Fatalf("the read of the replaced file: digest %x present=%v, want %x", got, ok, want)
			}
		})
	}
}

// The new file read afterwards is the later read, and it is what the path
// holds for the material, as for any path read twice.
func TestReplacedFile_ALaterReadOfTheNewFileStands(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	p := filepath.Join(ws, "f.txt")
	if err := os.WriteFile(p, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := fdFileIDOf(t, p); !ok {
		t.Skip("this filesystem reports no birth time; files are tracked by path only")
	}
	h.handleEvent(openPermEvent(t, p), h.seq.Add(1))
	replaceFile(t, h, p, "new content")
	h.handleEvent(openPermEvent(t, p), h.seq.Add(1))
	want := sha256.Sum256([]byte("new content"))
	if got, ok := h.Digests()[p]; !ok || got != want {
		t.Fatalf("a read of the new file after its close-write: digest %x present=%v, want %x", got, ok, want)
	}
}

// What the replacement must not relax: an open of a file queued before that
// same file's close-write is the writer's own (#14942), and it never stands.
func TestReplacedFile_TheNewFilesOwnCreateOpenStillNeverStands(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	p := filepath.Join(ws, "f.txt")
	if err := os.WriteFile(p, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := fdFileIDOf(t, p); !ok {
		t.Skip("this filesystem reports no birth time; files are tracked by path only")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o644); err != nil { // the new file's O_CREAT
		t.Fatal(err)
	}
	createOpen := openPermEvent(t, p)
	if err := os.WriteFile(p, []byte("new content"), 0o644); err != nil {
		t.Fatal(err)
	}
	openSeq, closeSeq := h.seq.Add(1), h.seq.Add(1)
	h.handleEvent(closeWriteEvent(t, p, 1), closeSeq)
	h.handleEvent(createOpen, openSeq)
	if d, ok := h.Digests()[p]; ok {
		t.Fatalf("the new file's own create-open is reported (%x, empty=%v)", d, d == emptyDigest)
	}
}

// A file the harvest cannot reach any more is kept on the strength of the
// close-writes the handler saw. After a queue overflow it may have missed one,
// so such a digest is dropped (fail closed; the overflow is already a gap).
func TestReplacedFile_AfterAQueueOverflowTheUncheckableReadIsDropped(t *testing.T) {
	// The overflow may have hidden a write to the old file after the read,
	// whether or not the handler saw the build write it before (Codex,
	// #15555 round 1: an input the build never wrote escaped the check).
	for _, writtenFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("written-by-the-build-first=%v", writtenFirst), func(t *testing.T) {
			ws := t.TempDir()
			h := newWrittenTestHandler(t, ws)
			p := filepath.Join(ws, "f.txt")
			if err := os.WriteFile(p, []byte("old content"), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, ok := fdFileIDOf(t, p); !ok {
				t.Skip("this filesystem reports no birth time; files are tracked by path only")
			}
			if writtenFirst {
				h.handleEvent(closeWriteEvent(t, p, 1), h.seq.Add(1))
			}
			h.handleEvent(openPermEvent(t, p), h.seq.Add(1))
			replaceFile(t, h, p, "new content")
			h.handleEvent(&unix.FanotifyEventMetadata{Mask: unix.FAN_Q_OVERFLOW, Fd: -1}, h.seq.Add(1))
			if d, ok := h.Digests()[p]; ok {
				t.Fatalf("after an overflow an uncheckable read is reported (%x)", d)
			}
		})
	}
}

// Without an overflow, an input the build never wrote keeps its read after
// git replaces it: nothing wrote the file that was read.
func TestReplacedFile_AnUnwrittenInputKeepsItsRead(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	p := filepath.Join(ws, "f.txt")
	if err := os.WriteFile(p, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := fdFileIDOf(t, p); !ok {
		t.Skip("this filesystem reports no birth time; files are tracked by path only")
	}
	h.handleEvent(openPermEvent(t, p), h.seq.Add(1))
	replaceFile(t, h, p, "new content")
	if got, ok := h.Digests()[p]; !ok || got != sha256.Sum256([]byte("old content")) {
		t.Fatalf("an unwritten input lost its read to its replacement: %x present=%v", got, ok)
	}
}

// A superseded digest is dropped by the same close-writes as a held one: the
// replaced file written after it was read (through a descriptor still open on
// it) no longer holds what was read, and nothing restores the read.
func TestReplacedFile_ALaterWriteOfTheOldFileDropsItsRead(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	p := filepath.Join(ws, "f.txt")
	if err := os.WriteFile(p, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := fdFileIDOf(t, p); !ok {
		t.Skip("this filesystem reports no birth time; files are tracked by path only")
	}
	h.handleEvent(openPermEvent(t, p), h.seq.Add(1))
	oldWrite := closeWriteEvent(t, p, 1) // a writer still holding the old file
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	h.handleEvent(openPermEvent(t, p), h.seq.Add(1)) // the new file's create open
	h.handleEvent(oldWrite, h.seq.Add(1))
	if err := os.WriteFile(p, []byte("new content"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.handleEvent(closeWriteEvent(t, p, 1), h.seq.Add(1))
	if d, ok := h.Digests()[p]; ok {
		t.Fatalf("the old file was written after it was read, yet a digest stands (%x)", d)
	}
}

// Only a replacement shown at harvest lets an unreachable read stand. When the
// name still leads to the same file and re-reading it fails, nothing confirms
// the digest, so it is dropped (Codex, #15555 round 2).
func TestReplacedFile_AFailedRehashOfTheSameFileDropsTheRead(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	p := filepath.Join(ws, "f.txt")
	if err := os.WriteFile(p, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := fdFileIDOf(t, p); !ok {
		t.Skip("this filesystem reports no birth time; files are tracked by path only")
	}
	h.handleEvent(closeWriteEvent(t, p, 1), h.seq.Add(1))
	h.handleEvent(openPermEvent(t, p), h.seq.Add(1))
	prev := harvestHash
	harvestHash = func(int) ([32]byte, int64, error) { return [32]byte{}, 0, errors.New("read failed") }
	t.Cleanup(func() { harvestHash = prev })
	if d, ok := h.Digests()[p]; ok {
		t.Fatalf("a digest the harvest could not confirm is reported (%x)", d)
	}
}
