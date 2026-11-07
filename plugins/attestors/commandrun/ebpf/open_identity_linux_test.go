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

package ebpf

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The capture pool reopens /proc/<pid>/fd/<fd> some time after the openat
// returned. If the tracee closed that fd and opened another file on the same
// number in between, the pool used to hash the second file and sign it under
// the first one's path. Measured 2026-10-13 with tracebench's correctness
// harness: g++ opens /usr/lib/locale/C.utf8/LC_MESSAGES (a directory), closes
// it, and opens LC_MESSAGES/SYS_LC_MESSAGES on the same fd; the receipt
// carried SYS_LC_MESSAGES's digest for the directory, in 1 of 4 runs of a
// plain serial C++ build on main. These tests pin the kernel identity the
// openat record now carries and the check against the captured descriptor.

// statDev is st's st_dev, the encoding every decoded event's Dev carries.
func statDev(t *testing.T, st os.FileInfo) uint64 {
	t.Helper()
	return uint64(st.Sys().(*syscall.Stat_t).Dev) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
}

// fileGeneration is path's inode generation as FS_IOC_GETVERSION reports it,
// which is the inode's i_generation the BPF program reads. A test that needs
// a verifiable descriptor skips on a filesystem that reports none.
func fileGeneration(t *testing.T, path string) uint32 {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gen, err := unix.IoctlGetUint32(int(f.Fd()), fsIocGetVersion)
	if err != nil {
		t.Skipf("%s: the filesystem reports no inode generation (%v), so no capture there is verifiable", path, err)
	}
	return gen
}

func openedAs(t *testing.T, path string) *OpenatEvent {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	return &OpenatEvent{Path: path, Ino: sys.Ino, Dev: statDev(t, st), Mode: sys.Mode, Gen: fileGeneration(t, path), SizeAtOpen: uint64(st.Size())}
}

func TestDecodeOpenatEvent_CarriesIdentity(t *testing.T) {
	raw := make([]byte, openatEventSize)
	binary.LittleEndian.PutUint32(raw[0:], EVT_OPENAT)
	binary.LittleEndian.PutUint32(raw[16:], 4242)
	binary.LittleEndian.PutUint64(raw[32:], 111)          // task_start
	binary.LittleEndian.PutUint64(raw[40:], 222)          // leader_start
	binary.LittleEndian.PutUint64(raw[48:], 333)          // parent_start
	binary.LittleEndian.PutUint32(raw[60:], 7)            // fd
	binary.LittleEndian.PutUint64(raw[72:], 1234)         // size_at_open
	binary.LittleEndian.PutUint64(raw[80:], 0xabcdef0123) // ino
	binary.LittleEndian.PutUint32(raw[88:], 259<<20|3)    // dev (kernel encoding)
	binary.LittleEndian.PutUint32(raw[92:], unix.S_IFDIR|0o755)
	binary.LittleEndian.PutUint32(raw[96:], 0x5eed1234) // gen
	binary.LittleEndian.PutUint32(raw[104:], 31337)     // ns_pid
	copy(raw[112:], "g++")
	copy(raw[128:], "/usr/lib/locale/C.utf8/LC_MESSAGES")
	ev, err := decodeOpenatEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if openatEventSize != 4224 {
		t.Errorf("openat record is %d bytes; the C struct is 4224", openatEventSize)
	}
	if ev.FD != 7 || ev.NsPID != 31337 || ev.SizeAtOpen != 1234 || ev.Ino != 0xabcdef0123 || ev.Dev != unix.Mkdev(259, 3) ||
		ev.Mode != unix.S_IFDIR|0o755 || ev.Gen != 0x5eed1234 ||
		ev.Comm != "g++" || ev.Path != "/usr/lib/locale/C.utf8/LC_MESSAGES" ||
		ev.TaskLifetime != (TaskLifetime{TaskStart: 111, LeaderStart: 222, ParentStart: 333}) {
		t.Errorf("decoded %+v", ev)
	}
}

func TestCapturedIsOpened_SameFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.h")
	if err := os.WriteFile(p, []byte("int a;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !CapturedIsOpened(openedAs(t, p), f) {
		t.Errorf("the captured descriptor is the opened file and must be accepted")
	}
}

// TestCapturedIsOpened_DirectoryFdReusedByFile is the measured case: the event
// was a directory open, the captured descriptor is a regular file.
func TestCapturedIsOpened_DirectoryFdReusedByFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "SYS_LC_MESSAGES")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if CapturedIsOpened(openedAs(t, dir), f) {
		t.Errorf("a directory's open record must not accept a regular file's descriptor")
	}
}

// TestCapturedIsOpened_FileFdReusedByOtherFile: same type, same size, a
// different inode. Only the identity can tell them apart.
func TestCapturedIsOpened_FileFdReusedByOtherFile(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.h"), filepath.Join(dir, "b.h")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("same size\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if CapturedIsOpened(openedAs(t, a), f) {
		t.Errorf("a.h's open record must not accept b.h's descriptor")
	}
}

// TestCapturedIsOpened_NoKernelIdentity: a record without identity (the
// kernel could not read the file) cannot be checked; it is refused, so the
// caller falls back to the path, rather than trusting whatever the fd holds.
func TestCapturedIsOpened_NoKernelIdentity(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.h")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if CapturedIsOpened(&OpenatEvent{Path: p}, f) {
		t.Errorf("an open record with no kernel identity must not vouch for a descriptor")
	}
}

// TestCapturedIsOpened_EqualSizeSwapIsRefusedEverywhere: type and size are
// not identity. An equal-size file on the reused fd must be refused even
// where a filesystem's stat identity is unreliable (overlayfs), because
// accepting it signs the second file's content under the first path.
func TestCapturedIsOpened_EqualSizeSwapIsRefusedEverywhere(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.h"), filepath.Join(dir, "b.h")
	if err := os.WriteFile(a, []byte("int a = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("int b = 2;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ev := openedAs(t, a)
	f, err := os.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if st, _ := f.Stat(); uint64(st.Size()) != ev.SizeAtOpen {
		t.Fatalf("fixture: the two files must be the same size")
	}
	if CapturedIsOpened(ev, f) {
		t.Errorf("an equal-size, same-type file on a reused fd must be refused")
	}
}

// TestCapturedIsOpened_RecycledInodeIsRefused: device, inode number and type
// do not tell a recycled inode apart. If the tracee unlinks and closes A, then
// opens B, which the filesystem gave A's freed inode number, on the same fd,
// all three match and B's content would be signed under A's path. The inode
// generation changes on reuse. Here the descriptor is the file with the
// record's device, inode and type, and only the generation differs, which is
// exactly what the capture sees in that race.
func TestCapturedIsOpened_RecycledInodeIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b.h")
	if err := os.WriteFile(p, []byte("int b;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ev := openedAs(t, p)
	ev.Gen++ // A: the same inode number, the generation before the reuse
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if CapturedIsOpened(ev, f) {
		t.Errorf("a descriptor whose inode generation differs from the open record's is a recycled inode and must be refused")
	}
}

// TestCapturedIsOpened_RecycledInodeAfterUnlink reproduces the race on the
// filesystem itself: A is opened (its identity recorded), unlinked and closed,
// and files are created until one lands on A's inode number. Skipped when the
// filesystem never reuses it within the attempts.
func TestCapturedIsOpened_RecycledInodeAfterUnlink(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.h")
	if err := os.WriteFile(a, []byte("int a;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ev := openedAs(t, a)
	if err := os.Remove(a); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 64; i++ {
		b := filepath.Join(dir, fmt.Sprintf("b%d.h", i))
		if err := os.WriteFile(b, []byte("int b;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(b)
		if err != nil {
			t.Fatal(err)
		}
		if st.Sys().(*syscall.Stat_t).Ino != ev.Ino {
			continue
		}
		f, err := os.Open(b)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if CapturedIsOpened(ev, f) {
			t.Errorf("%s reuses a.h's inode %d; its descriptor must not be accepted for a.h's open", b, ev.Ino)
		}
		return
	}
	t.Skip("the filesystem did not reuse the freed inode number within 64 creates")
}

// TestCapturedIsOpened_UnverifiableGenerationIsRefused: a descriptor whose
// filesystem reports no inode generation cannot be told from a recycled
// inode, so it is refused (the caller falls back to the path), not accepted on
// device, inode and type alone. A pipe stands in for such a filesystem.
func TestCapturedIsOpened_UnverifiableGenerationIsRefused(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	st, err := r.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unix.IoctlGetUint32(int(r.Fd()), fsIocGetVersion); err == nil {
		t.Skip("this kernel reports an inode generation for a pipe")
	}
	sys := st.Sys().(*syscall.Stat_t)
	ev := &OpenatEvent{Ino: sys.Ino, Dev: statDev(t, st), Mode: sys.Mode}
	if CapturedIsOpened(ev, r) {
		t.Errorf("a descriptor with no verifiable inode generation must be refused")
	}
}
