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

	"golang.org/x/sys/unix"
)

// inoGeneration plays a filesystem whose generation is read from the
// descriptor: it answers from the descriptor's own inode, so a generation
// taken from any other file (another open, a later file under the name)
// shows up as the wrong number.
func inoGeneration(fd int, ino uint64) (uint32, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Ino != ino {
		return 0, false
	}
	return uint32(st.Ino) + 1000, true //nolint:gosec // a test stand-in, truncation is fine
}

// #17697: gcc writes /tmp/ccXXXX.s, as reads it, gcc deletes it, and the
// next cgo compile's temporary gets the same inode number under another name.
// fanotify's digest of each name was taken from the descriptor the reader
// opened, but DigestFiles named that file by dev and ino alone, so once the
// number was reused the eBPF open (dev, ino, generation) could not be matched
// to it and every such read became an unhashed open (8 on mint-x86-2). The
// generation read from the hashed descriptor goes with the digest.
func TestDigestFilesCarryTheHashedDescriptorsGeneration(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.FileGeneration = inoGeneration
	p := filepath.Join(ws, "cc1.s")
	if err := os.WriteFile(p, []byte("\t.file \"x.c\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := fdFileIDOf(t, p); !ok {
		t.Skip("this filesystem reports no birth time; files are tracked by path only")
	}
	deliverOpenPerm(t, h, p)
	got, ok := h.DigestFiles()[p]
	if !ok {
		t.Fatalf("DigestFiles() has no entry for %s", p)
	}
	ino := inoOf(t, p)
	if got[1] != ino || got[2] != uint64(uint32(ino)+1000) { //nolint:gosec // as inoGeneration
		t.Fatalf("DigestFiles()[%s] = %v, want ino %d gen %d", p, got, ino, uint32(ino)+1000) //nolint:gosec // as above
	}
}

// No generation reader, or one that cannot answer, leaves the generation
// unknown (0): the digest's file is then named by dev and ino alone, as
// before, and a reused number keeps the read a gap.
func TestDigestFilesWithoutAGenerationLeaveItUnknown(t *testing.T) {
	for name, gen := range map[string]func(int, uint64) (uint32, bool){
		"no reader":      nil,
		"reader refuses": func(int, uint64) (uint32, bool) { return 99, false },
	} {
		t.Run(name, func(t *testing.T) {
			ws := t.TempDir()
			h := newWrittenTestHandler(t, ws)
			h.FileGeneration = gen
			p := filepath.Join(ws, "in")
			if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, ok := fdFileIDOf(t, p); !ok {
				t.Skip("this filesystem reports no birth time; files are tracked by path only")
			}
			deliverOpenPerm(t, h, p)
			if got := h.DigestFiles()[p]; got[2] != 0 {
				t.Fatalf("DigestFiles()[%s] = %v, want generation 0 (unknown)", p, got)
			}
		})
	}
}

// The generation names the file the held digest is of, not the newest file
// under the name: when the newer file's digest is dropped (its own close-write
// after the read) and the older file's superseded digest takes the slot back,
// the older file's generation comes back with it.
func TestARestoredDigestBringsItsOwnGeneration(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.FileGeneration = inoGeneration
	p := filepath.Join(ws, "f.txt")
	if err := os.WriteFile(p, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := fdFileIDOf(t, p); !ok {
		t.Skip("this filesystem reports no birth time; files are tracked by path only")
	}
	oldIno := inoOf(t, p)
	h.handleEvent(openPermEvent(t, p), h.seq.Add(1))
	// The new file's create open is held, then its close-write drops it.
	replaceFile(t, h, p, "new content")
	if inoOf(t, p) == oldIno {
		t.Skip("the new file shares the old one's inode number; the test needs two numbers")
	}
	got, ok := h.DigestFiles()[p]
	if !ok {
		t.Fatalf("DigestFiles() has no entry for %s after the replacement", p)
	}
	if got[1] != oldIno || got[2] != uint64(uint32(oldIno)+1000) { //nolint:gosec // as inoGeneration
		t.Fatalf("DigestFiles()[%s] = %v, want the old file's ino %d and its generation %d", p, got, oldIno, uint32(oldIno)+1000) //nolint:gosec // as above
	}
}
