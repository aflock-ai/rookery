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
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

type bindCall struct {
	tid           int
	seq, dev, ino uint64
}

// openForBinding delivers one FAN_OPEN_PERM of path by thread 72 at seq to h.
func openForBinding(t *testing.T, h *Handler, path string, seq uint64) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	h.handleEvent(&unix.FanotifyEventMetadata{Mask: unix.FAN_OPEN_PERM, Fd: int32(fd), Pid: 72}, seq) //nolint:gosec // an fd fits int32
}

func bindingHandler(t *testing.T) (*Handler, string) {
	t.Helper()
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.reportsTID = true
	h.readThread = func(int) (taskID, error) { return taskID{tgid: 7, start: 500}, nil }
	p := filepath.Join(ws, "cc3.s")
	if err := os.WriteFile(p, []byte("temporary 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return h, p
}

// Every open the handler hashes is bound, before the answer, to the opening
// thread and the event's sequence, with the file it hashed, and its digest is
// harvested by that sequence (#18197).
func TestAHashedOpenIsBoundToItsThreadAndSequence(t *testing.T) {
	h, p := bindingHandler(t)
	var calls []bindCall
	h.SetBindOpen(func(tid int, seq, dev, ino uint64) bool {
		calls = append(calls, bindCall{tid, seq, dev, ino})
		return true
	})
	openForBinding(t, h, p, 5)
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	want := bindCall{72, 5, uint64(st.Dev), uint64(st.Ino)} //nolint:unconvert // Stat_t field widths differ across GOARCH
	if len(calls) != 1 || calls[0] != want {
		t.Fatalf("bind calls %+v, want [%+v]", calls, want)
	}
	if got, ok := h.BoundDigests()[5]; !ok || got != sha256.Sum256([]byte("temporary 3\n")) {
		t.Fatalf("bound digest for seq 5: %x (held %v)", got, ok)
	}
	if s := h.GetStats(); s.OpensBound != 1 || s.OpenBindFailures != 0 {
		t.Fatalf("bound %d failures %d, want 1 and 0", s.OpensBound, s.OpenBindFailures)
	}
}

// A binding the tracer could not store is no binding: nothing is harvested
// for it, so no record can carry a sequence the merge would trust. Without a
// thread (no FAN_REPORT_TID) or past 32 bits of sequence nothing is bound.
func TestAnOpenThatCannotBeBoundIsNotHarvested(t *testing.T) {
	t.Run("the tracer refused it", func(t *testing.T) {
		h, p := bindingHandler(t)
		h.SetBindOpen(func(int, uint64, uint64, uint64) bool { return false })
		openForBinding(t, h, p, 5)
		if _, ok := h.BoundDigests()[5]; ok {
			t.Fatal("a refused binding was harvested")
		}
		if s := h.GetStats(); s.OpenBindFailures != 1 {
			t.Fatalf("failures %d, want 1", s.OpenBindFailures)
		}
	})
	t.Run("no thread named", func(t *testing.T) {
		h, p := bindingHandler(t)
		h.reportsTID = false
		called := false
		h.SetBindOpen(func(int, uint64, uint64, uint64) bool { called = true; return true })
		openForBinding(t, h, p, 5)
		if called || len(h.BoundDigests()) != 0 {
			t.Fatal("an open with no thread named was bound")
		}
	})
	t.Run("a sequence past 32 bits", func(t *testing.T) {
		h, p := bindingHandler(t)
		called := false
		h.SetBindOpen(func(int, uint64, uint64, uint64) bool { called = true; return true })
		openForBinding(t, h, p, 1<<32)
		if called || len(h.BoundDigests()) != 0 {
			t.Fatal("a sequence that does not fit the record's 32 bits was bound")
		}
	})
}
