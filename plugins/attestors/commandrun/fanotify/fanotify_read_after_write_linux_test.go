// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A file the build writes, closes, and then reads (an object file the linker
// reads, a generated source the compiler reads) is an intermediate: a material
// carrying the content that was read (commandrun README "4-way file
// classification"; TraceOutputs doc). The read's FAN_OPEN_PERM comes after the
// writer's FAN_CLOSE_WRITE in the kernel queue, so its hash is that content.
//
// The handler runs events on a worker pool, so the order it HANDLES them in is
// not the order the kernel queued them in. On tracebench-1 (2026-10-24) a
// 301-object `make -j` recorded 79 to 98 of the objects as materials, a
// different set every run, because whether the linker's open was refused
// depended on whether a worker had already handled the compiler's close-write.

func openPermEvent(t *testing.T, path string) *unix.FanotifyEventMetadata {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	return &unix.FanotifyEventMetadata{Mask: unix.FAN_OPEN_PERM, Fd: int32(fd), Pid: 1}
}

func closeWriteEvent(t *testing.T, path string, pid int) *unix.FanotifyEventMetadata {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	return &unix.FanotifyEventMetadata{Mask: unix.FAN_CLOSE_WRITE, Fd: int32(fd), Pid: int32(pid)}
}

func TestReadAfterClose_TheReadKeepsTheWrittenContent(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	obj := filepath.Join(ws, "u0.o")
	if err := os.WriteFile(obj, nil, 0o644); err != nil { // the compiler's O_CREAT
		t.Fatal(err)
	}
	deliverOpenPerm(t, h, obj)
	if err := os.WriteFile(obj, []byte("object code"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverCloseWrite(t, h, obj, 1)
	deliverOpenPerm(t, h, obj) // the linker reads it

	want := sha256.Sum256([]byte("object code"))
	if got, ok := h.Digests()[obj]; !ok || got != want {
		t.Fatalf("the linker's read of a closed object: digest %x present=%v, want %x", got, ok, want)
	}
}

// The outcome is a function of the kernel's queue order, never of which worker
// got there first: every handling order of the same three queued events gives
// the same digests.
func TestReadAfterClose_HandlingOrderDoesNotChangeTheDigests(t *testing.T) {
	type ev struct {
		name string
		seq  uint64
	}
	queued := []ev{{"create-open", 1}, {"close-write", 2}, {"read-open", 3}}
	orders := [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	want := sha256.Sum256([]byte("object code"))
	for _, order := range orders {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			ws := t.TempDir()
			h := newWrittenTestHandler(t, ws)
			obj := filepath.Join(ws, "u0.o")
			if err := os.WriteFile(obj, []byte("object code"), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, i := range order {
				e := queued[i]
				if e.name == "close-write" {
					h.handleEvent(closeWriteEvent(t, obj, 1), e.seq)
				} else {
					h.handleEvent(openPermEvent(t, obj), e.seq)
				}
			}
			got := h.Digests()
			if len(got) != 1 || got[obj] != want {
				t.Fatalf("order %v: Digests() = %x, want only %s -> %x", order, got, obj, want)
			}
		})
	}
	// An open queued before the close is the writer's own (or one that raced
	// the write): it never stands, whichever order the workers took.
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		ws := t.TempDir()
		h := newWrittenTestHandler(t, ws)
		out := filepath.Join(ws, "copy.bin")
		if err := os.WriteFile(out, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		pre := []func(){
			func() { h.handleEvent(openPermEvent(t, out), 1) },
			func() { h.handleEvent(closeWriteEvent(t, out, 1), 2) },
		}
		for _, i := range order {
			pre[i]()
		}
		if d, ok := h.Digests()[out]; ok {
			t.Fatalf("order %v: an open queued before the close-write is reported (%x)", order, d)
		}
	}
}

// A close-write whose sender has already exited (or is not in the build's
// process group) cannot be proven to be the build's, so its content is not
// hashed as a product. It still says the file changed: the open-time digest
// queued before it describes bytes the file no longer holds (#14942's empty
// hash, reached when the writer exits before a worker handles its close).
func TestCloseWrite_FromAnExitedWriterStillDropsThePreWriteDigest(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.SetBuildPgid(1) // pid 1 is in "the build"; the exited writer is not
	out := filepath.Join(ws, "copy.bin")
	if err := os.WriteFile(out, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPerm(t, h, out)
	if err := os.WriteFile(out, []byte("the copied bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	const gone = 0x3ffffff0 // above pid_max: Getpgid fails as for an exited sender
	deliverCloseWrite(t, h, out, gone)
	if d, ok := h.Digests()[out]; ok {
		t.Fatalf("pre-write digest %x survives a close-write from an exited writer (empty=%v)", d, d == emptyDigest)
	}
}

// git writes index.lock and renames it to index. A worker that reads the
// close-write after the rename resolves the new name, so a path-keyed drop
// would leave index.lock's empty O_CREAT digest standing in some runs and
// not others. The close-write names the file, whatever it is called now.
func TestCloseWrite_AfterARenameDropsTheOldNamesDigest(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	lock, final := filepath.Join(ws, "index.lock"), filepath.Join(ws, "index")
	if err := os.WriteFile(lock, nil, 0o644); err != nil { // O_CREAT|O_EXCL
		t.Fatal(err)
	}
	deliverOpenPerm(t, h, lock)
	if err := os.WriteFile(lock, []byte("new index"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(lock, final); err != nil {
		t.Fatal(err)
	}
	deliverCloseWrite(t, h, final, 1)
	if d, ok := h.Digests()[lock]; ok {
		t.Fatalf("index.lock keeps its pre-write digest %x after its close-write (empty=%v)", d, d == emptyDigest)
	}
}

// The file-keyed written set is capped like the path-keyed one (Codex, #15447
// round 1): past MaxDigests it stops growing and the handler stops storing new
// open-time digests, and a digest already held under a file's old name is
// still dropped when that file's close-write comes.
func TestCloseWrite_FileKeyedWrittenSetIsCapped(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.MaxDigests = 1
	held := filepath.Join(ws, "held.lock")
	if err := os.WriteFile(held, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPerm(t, h, held) // held under its old name
	for i := 0; i < 50; i++ {
		p := filepath.Join(ws, fmt.Sprintf("out%d", i))
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		deliverCloseWrite(t, h, p, 1)
	}
	if n := len(h.writtenFile); n > h.MaxDigests {
		t.Fatalf("file-keyed written set holds %d entries past MaxDigests=%d", n, h.MaxDigests)
	}
	if !h.writtenFull {
		t.Fatal("past the cap the handler still claims it can tell written files from read ones")
	}
	renamed := filepath.Join(ws, "held")
	if err := os.WriteFile(held, []byte("written"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(held, renamed); err != nil {
		t.Fatal(err)
	}
	deliverCloseWrite(t, h, renamed, 1)
	if d, ok := h.Digests()[held]; ok {
		t.Fatalf("past the cap, held.lock keeps its pre-write digest %x", d)
	}
	fresh := filepath.Join(ws, "fresh-input")
	if err := os.WriteFile(fresh, []byte("in"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPerm(t, h, fresh)
	if _, ok := h.Digests()[fresh]; ok {
		t.Fatal("past the cap a new open-time digest was stored")
	}
}

// An inode number is reused once a file is unlinked and closed. Reading input
// A and deleting it, then writing an unrelated B that the filesystem gives A's
// old inode, must not drop A's material digest (Codex, #15447 round 2). The
// reuse is forced here by delivering B's close-write with A's identity but a
// later birth time, which is what a reused inode reports.
func TestCloseWrite_ReusedInodeKeepsTheDeletedInputsDigest(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	a := filepath.Join(ws, "a.input")
	if err := os.WriteFile(a, []byte("input A"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(a, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	idA, ok := fdFileID(int32(fd))
	_ = unix.Close(fd)
	if !ok {
		t.Skip("this filesystem reports no birth time; files are tracked by path only")
	}
	deliverOpenPerm(t, h, a)
	if err := os.Remove(a); err != nil {
		t.Fatal(err)
	}
	reused := idA
	reused.btimeSec++ // same dev and inode number, a later file
	h.markWritten(filepath.Join(ws, "b.output"), reused, h.seq.Add(1))
	want := sha256.Sum256([]byte("input A"))
	if got, ok := h.Digests()[a]; !ok || got != want {
		t.Fatalf("deleted input A lost its digest to a later file in its inode (present=%v)", ok)
	}
}

// Past the cap a close-write whose file cannot be remembered must not leave a
// digest of that file under another name (Codex, #15447 round 3): an open
// queued after the close but handled first, under the old name, then a rename
// and the delayed close. Nothing could check that digest at harvest.
func TestCloseWrite_OverCapDropsEveryAliasOfAnUnrememberedFile(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.MaxDigests = 2
	for i := 0; i < 3; i++ { // fill both written sets
		p := filepath.Join(ws, fmt.Sprintf("filler%d", i))
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		deliverCloseWrite(t, h, p, 1)
	}
	old, renamed := filepath.Join(ws, "old"), filepath.Join(ws, "new")
	if err := os.WriteFile(old, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := fdFileIDOf(t, old); !ok {
		t.Skip("this filesystem reports no birth time; files are tracked by path only")
	}
	closeSeq, openSeq := h.seq.Add(1), h.seq.Add(1)
	h.writtenFull = false // the open is handled before anything says the set is full
	h.handleEvent(openPermEvent(t, old), openSeq)
	if _, ok := h.Digests()[old]; !ok {
		t.Fatal("precondition: the open's digest is held")
	}
	if err := os.Rename(old, renamed); err != nil {
		t.Fatal(err)
	}
	h.handleEvent(closeWriteEvent(t, renamed, 1), closeSeq)
	if d, ok := h.Digests()[old]; ok {
		t.Fatalf("over the cap, %s keeps digest %x of a file nothing can check", old, d)
	}
}

func fdFileIDOf(t *testing.T, path string) (fileID, bool) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	return fdFileID(int32(fd))
}
