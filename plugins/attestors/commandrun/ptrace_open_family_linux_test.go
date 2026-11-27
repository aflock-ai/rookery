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

//go:build linux && (amd64 || arm64)

// #14042: the ptrace backend recorded an open only when the syscall was
// openat, so a read through open(2), creat, openat2 or open_by_handle_at was
// missing from the materials with nothing saying so.

package commandrun

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openFamilyCase is one syscall that opens a file, as this architecture
// numbers it. args builds its entry arguments from the path's address in
// this process, an open_how's address, and a file handle's address.
type openFamilyCase struct {
	name  string
	nr    uint64
	write bool // the call opens for writing only (creat)
	args  func(path, how, handle uint64) []uint64
}

const regATFDCWD = 1<<64 - 100 // AT_FDCWD as the register holds it

// commonOpenFamily is every open-family syscall both architectures have.
func commonOpenFamily() []openFamilyCase {
	return []openFamilyCase{
		{name: "openat", nr: unix.SYS_OPENAT, args: func(p, _, _ uint64) []uint64 { return []uint64{regATFDCWD, p, unix.O_RDONLY} }},
		{name: "openat2", nr: unix.SYS_OPENAT2, args: func(p, h, _ uint64) []uint64 { return []uint64{regATFDCWD, p, h, 24} }},
		{name: "open_by_handle_at", nr: unix.SYS_OPEN_BY_HANDLE_AT, args: func(_, _, fh uint64) []uint64 { return []uint64{regATFDCWD, fh, unix.O_RDONLY} }},
	}
}

// TestEveryOpenFamilySyscallIsRecorded drives the tracer's own entry and exit
// handlers with the stops a real trace delivers, once per open-family
// syscall of this architecture, and requires each open to be recorded under
// the file's path: as a read for a read open, as a write for creat.
func TestEveryOpenFamilySyscallIsRecorded(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	for _, c := range openFamilyCases() {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(dir, c.name)
			if err := os.WriteFile(path, []byte(c.name), 0o600); err != nil {
				t.Fatal(err)
			}
			mode := unix.O_RDONLY
			if c.write {
				mode = unix.O_WRONLY
			}
			// The descriptor the "kernel" returns, really open here, so
			// /proc/<pid>/fd/<n> names the file.
			fd, err := unix.Open(path, mode, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Close(fd) })
			buf := make([]byte, MAX_PATH_LEN+1)
			copy(buf, path)
			var how [24]byte // open_how{flags: O_RDONLY, mode: 0, resolve: 0}
			handle := make([]byte, 16)
			p := newDigestTestContext(t)
			entry := openFamilyRegs(c.nr, c.args(
				uint64(uintptr(unsafe.Pointer(&buf[0]))),
				uint64(uintptr(unsafe.Pointer(&how[0]))),
				uint64(uintptr(unsafe.Pointer(&handle[0])))))
			if err := p.handleSyscall(pid, entry); err != nil {
				t.Fatalf("entry: %v", err)
			}
			p.handleSyscallExit(pid, openFamilyExitRegs(c.nr, uint64(fd))) //nolint:gosec // an open descriptor
			info := p.getProcInfo(pid)
			digest, opened := info.OpenedFiles[path]
			if !opened {
				t.Fatalf("%s of %s is not in OpenedFiles (%d entries)", c.name, path, len(info.OpenedFiles))
			}
			if c.write {
				if info.FileOps == nil || len(info.FileOps.Writes) != 1 || info.FileOps.Writes[0].Path != path {
					t.Fatalf("%s of %s is not recorded as a write", c.name, path)
				}
				return
			}
			if digest == nil {
				t.Fatalf("%s of %s was read but recorded with no digest", c.name, path)
			}
		})
	}
}

// openFamilyFile writes a file and opens it with mode, standing in for the
// descriptor the kernel returned. It returns the path and the descriptor.
func openFamilyFile(t *testing.T, name string, mode int) (string, uint64) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, mode, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return path, uint64(fd) //nolint:gosec // an open descriptor
}

// A pathless open (open_by_handle_at, openat2 under RESOLVE_IN_ROOT) is named
// only by the descriptor it returns. When a task sharing the descriptor table
// could have replaced that descriptor during the open, the file on it may be
// the sibling's, so nothing is recorded and the open is counted unproven.
func TestAPathlessOpenWhoseDescriptorASiblingCanReplaceIsNotRecorded(t *testing.T) {
	pid := os.Getpid()
	const sib = 1<<22 + 17 // a thread of pid; only the tracer's bookkeeping knows it
	path, n := openFamilyFile(t, "pathless", unix.O_RDONLY)
	buf := make([]byte, MAX_PATH_LEN+1)
	copy(buf, path)
	var how [24]byte
	binary.LittleEndian.PutUint64(how[16:], unix.RESOLVE_IN_ROOT)
	handle := make([]byte, 16)
	for _, c := range []struct {
		name string
		nr   uint64
		args []uint64
	}{
		{"open_by_handle_at", unix.SYS_OPEN_BY_HANDLE_AT, []uint64{regATFDCWD, uint64(uintptr(unsafe.Pointer(&handle[0]))), unix.O_RDONLY}},
		{"openat2 under RESOLVE_IN_ROOT", unix.SYS_OPENAT2, []uint64{regATFDCWD, uint64(uintptr(unsafe.Pointer(&buf[0]))), uint64(uintptr(unsafe.Pointer(&how[0]))), 24}},
	} {
		for _, churned := range []bool{true, false} {
			p := newDigestTestContext(t)
			p.threadGroup = map[int]int{pid: pid, sib: pid}
			if err := p.handleSyscall(pid, openFamilyRegs(c.nr, c.args)); err != nil {
				t.Fatalf("%s entry: %v", c.name, err)
			}
			if churned { // the sibling's dup3 onto the descriptor runs during the open
				if err := p.handleSyscall(sib, openFamilyRegs(unix.SYS_DUP3, []uint64{0, n, 0})); err != nil {
					t.Fatal(err)
				}
				p.handleSyscallExit(sib, openFamilyExitRegs(unix.SYS_DUP3, n))
			}
			p.handleSyscallExit(pid, openFamilyExitRegs(c.nr, n))
			_, recorded := p.getProcInfo(pid).OpenedFiles[path]
			switch {
			case churned && (recorded || p.namesUnproven == 0):
				t.Errorf("%s: a sibling could have replaced the descriptor, yet the open was recorded=%v unproven=%d", c.name, recorded, p.namesUnproven)
			case !churned && !recorded:
				t.Errorf("%s: with no sibling call the open was not recorded", c.name)
			}
		}
	}
}

// openat2's open_how is tracee memory: another thread can rewrite its access
// mode after the tracer reads it and before the kernel copies it. The mode
// recorded is the one the returned descriptor has, in both directions.
func TestAnOpenat2AccessModeIsTheDescriptorsNotTheOpenHowRead(t *testing.T) {
	pid := os.Getpid()
	for _, c := range []struct {
		name            string
		howMode, fdMode int
	}{
		{"open_how read as O_WRONLY, opened for reading", unix.O_WRONLY, unix.O_RDONLY},
		{"open_how read as O_RDONLY, opened for writing", unix.O_RDONLY, unix.O_WRONLY},
	} {
		t.Run(c.name, func(t *testing.T) {
			path, n := openFamilyFile(t, "how", c.fdMode)
			buf := make([]byte, MAX_PATH_LEN+1)
			copy(buf, path)
			var how [24]byte
			binary.LittleEndian.PutUint64(how[0:], uint64(c.howMode)) //nolint:gosec // an open mode
			p := newDigestTestContext(t)
			entry := openFamilyRegs(unix.SYS_OPENAT2, []uint64{regATFDCWD, uint64(uintptr(unsafe.Pointer(&buf[0]))), uint64(uintptr(unsafe.Pointer(&how[0]))), 24})
			if err := p.handleSyscall(pid, entry); err != nil {
				t.Fatal(err)
			}
			p.handleSyscallExit(pid, openFamilyExitRegs(unix.SYS_OPENAT2, n))
			info := p.getProcInfo(pid)
			digest, opened := info.OpenedFiles[path]
			wrote := info.FileOps != nil && len(info.FileOps.Writes) == 1
			if c.fdMode == unix.O_RDONLY && (!opened || digest == nil || wrote) {
				t.Errorf("a read open was recorded as opened=%v digest=%v write=%v; want a read with its digest", opened, digest != nil, wrote)
			}
			if c.fdMode == unix.O_WRONLY && (digest != nil || !wrote) {
				t.Errorf("a write open was recorded with digest=%v write=%v; want a write and no read", digest != nil, wrote)
			}
		})
	}
}

// A churned openat2 (a sibling's dup3 could have put another open file, here
// write-only or O_PATH, on its descriptor) is not named at all: neither the
// descriptor nor its mode is this open's. It used to be recorded as a read
// under the path read from tracee memory; now it is counted unproven, as every
// churned open is (openName, #15822), and the replacement can neither name it
// nor suppress the count.
func TestAnOpenat2OnAChurnedDescriptorIsCountedNotNamed(t *testing.T) {
	pid := os.Getpid()
	const sib = 1<<22 + 17
	for _, c := range []struct {
		name string
		mode int
	}{{"write-only replacement", unix.O_WRONLY}, {"O_PATH replacement", unix.O_PATH}} {
		t.Run(c.name, func(t *testing.T) {
			path, n := openFamilyFile(t, "churned", c.mode)
			buf := make([]byte, MAX_PATH_LEN+1)
			copy(buf, path)
			var how [24]byte // O_RDONLY, resolve 0
			p := newDigestTestContext(t)
			p.threadGroup = map[int]int{pid: pid, sib: pid}
			if err := p.handleSyscall(pid, openFamilyRegs(unix.SYS_OPENAT2, []uint64{regATFDCWD, uint64(uintptr(unsafe.Pointer(&buf[0]))), uint64(uintptr(unsafe.Pointer(&how[0]))), 24})); err != nil {
				t.Fatal(err)
			}
			if err := p.handleSyscall(sib, openFamilyRegs(unix.SYS_DUP3, []uint64{0, n, 0})); err != nil {
				t.Fatal(err)
			}
			p.handleSyscallExit(sib, openFamilyExitRegs(unix.SYS_DUP3, n))
			p.handleSyscallExit(pid, openFamilyExitRegs(unix.SYS_OPENAT2, n))
			if _, named := p.getProcInfo(pid).OpenedFiles[path]; named {
				t.Error("a churned openat2 was recorded under a name nothing proves")
			}
			if p.namesUnproven == 0 {
				t.Error("a descriptor a sibling could replace was not counted unproven")
			}
		})
	}
}

// O_CREAT and O_TRUNC leave no trace on the open file, so for openat2 they
// come only from open_how, which a racing thread can rewrite. The allow mode
// counts each read-only openat2 in its own gap, open-mode-unproven, so the
// fixed syscalls-untraced text no longer carries the caveat
// (openat2-open-mode-proof.md plan step 3): it names the switch and the gap.
func TestThePtraceCoverageGapNoLongerCarriesTheOpenat2Caveat(t *testing.T) {
	for _, gone := range []string{"O_CREAT", "O_TRUNC"} {
		if strings.Contains(ptraceUntracedSyscalls, gone) {
			t.Errorf("syscalls-untraced still states the openat2 %s caveat: %q", gone, ptraceUntracedSyscalls)
		}
	}
	for _, want := range []string{"CILOCK_PTRACE_OPENAT2", GapOpenModeUnproven} {
		if !strings.Contains(ptraceUntracedSyscalls, want) {
			t.Errorf("syscalls-untraced does not name %s: %q", want, ptraceUntracedSyscalls)
		}
	}
}

// Allowed (CILOCK_PTRACE_OPENAT2=allow), an openat2 that ran and that the
// kernel opened read-only without O_PATH is counted: its O_CREAT and O_TRUNC
// came from tracee memory, so nothing proves it created or truncated nothing
// (openat2-open-mode-proof.md D1). The mode is the descriptor's, from fdinfo,
// never open_how's: open_how here says O_RDWR for every case. An open that
// can write is recorded as a write already, and an O_PATH one opens no
// content, so neither is counted.
func TestAnAllowedReadOnlyOpenat2IsCountedOpenModeUnproven(t *testing.T) {
	pid := os.Getpid()
	for _, c := range []struct {
		name   string
		fdMode int
		want   uint64
	}{
		{"read-only", unix.O_RDONLY, 1},
		{"write-only", unix.O_WRONLY, 0},
		{"read-write", unix.O_RDWR, 0},
		{"O_PATH", unix.O_PATH, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			path, n := openFamilyFile(t, "mode", c.fdMode)
			buf := make([]byte, MAX_PATH_LEN+1)
			copy(buf, path)
			var how [24]byte
			binary.LittleEndian.PutUint64(how[0:], uint64(unix.O_RDWR))
			p := newDigestTestContext(t) // denyOpenat2 false: the allow mode
			if err := p.handleSyscall(pid, openFamilyRegs(unix.SYS_OPENAT2, []uint64{regATFDCWD, uint64(uintptr(unsafe.Pointer(&buf[0]))), uint64(uintptr(unsafe.Pointer(&how[0]))), 24})); err != nil {
				t.Fatal(err)
			}
			p.handleSyscallExit(pid, openFamilyExitRegs(unix.SYS_OPENAT2, n))
			if p.openat2UnprovenCount != c.want {
				t.Errorf("openat2UnprovenCount = %d, want %d", p.openat2UnprovenCount, c.want)
			}
		})
	}
}

// What cannot be read is counted, never assumed safe: a descriptor whose
// fdinfo is gone, and one a sibling sharing the descriptor table could have
// replaced (its mode would be the replacement's). A failed openat2 is
// counted too: it can fail after it created its file (an O_CREAT|O_DIRECT
// open the filesystem rejects returns EINVAL and leaves the new entry), and
// so is one that never reaches its exit stop (its task killed inside it).
func TestAnAllowedOpenat2WhoseModeCannotBeReadIsCounted(t *testing.T) {
	pid := os.Getpid()
	const sib = 1<<22 + 17
	open := func(t *testing.T, p *ptraceContext, path string) {
		t.Helper()
		buf := make([]byte, MAX_PATH_LEN+1)
		copy(buf, path)
		var how [24]byte // O_RDONLY
		if err := p.handleSyscall(pid, openFamilyRegs(unix.SYS_OPENAT2, []uint64{regATFDCWD, uint64(uintptr(unsafe.Pointer(&buf[0]))), uint64(uintptr(unsafe.Pointer(&how[0]))), 24})); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("fdinfo unreadable", func(t *testing.T) {
		path, _ := openFamilyFile(t, "gone", unix.O_RDONLY)
		p := newDigestTestContext(t)
		open(t, p, path)
		p.handleSyscallExit(pid, openFamilyExitRegs(unix.SYS_OPENAT2, 1<<20)) // no such descriptor
		if p.openat2UnprovenCount != 1 {
			t.Errorf("openat2UnprovenCount = %d, want 1", p.openat2UnprovenCount)
		}
	})
	t.Run("descriptor churned", func(t *testing.T) {
		path, n := openFamilyFile(t, "churned", unix.O_WRONLY)
		p := newDigestTestContext(t)
		p.threadGroup = map[int]int{pid: pid, sib: pid}
		open(t, p, path)
		if err := p.handleSyscall(sib, openFamilyRegs(unix.SYS_DUP3, []uint64{0, n, 0})); err != nil {
			t.Fatal(err)
		}
		p.handleSyscallExit(sib, openFamilyExitRegs(unix.SYS_DUP3, n))
		p.handleSyscallExit(pid, openFamilyExitRegs(unix.SYS_OPENAT2, n))
		if p.openat2UnprovenCount != 1 {
			t.Errorf("openat2UnprovenCount = %d, want 1 (a write-only replacement must not hide it)", p.openat2UnprovenCount)
		}
	})
	t.Run("no exit stop", func(t *testing.T) {
		// Killed or reaped inside the call, or still in it at the trace's
		// end: the filesystem may have created the file all the same.
		path, _ := openFamilyFile(t, "noexit", unix.O_RDONLY)
		p := newDigestTestContext(t)
		open(t, p, path)
		if p.openat2UnprovenCount != 1 {
			t.Errorf("openat2UnprovenCount = %d for an openat2 with no exit stop, want 1", p.openat2UnprovenCount)
		}
	})
	t.Run("failed", func(t *testing.T) {
		path, _ := openFamilyFile(t, "failed", unix.O_RDONLY)
		p := newDigestTestContext(t)
		open(t, p, path)
		p.handleSyscallExit(pid, openFamilyExitRegs(unix.SYS_OPENAT2, ^uint64(21))) // -EINVAL
		if p.openat2UnprovenCount != 1 {
			t.Errorf("openat2UnprovenCount = %d for a failed openat2, want 1 (a failed open can still have created its file)", p.openat2UnprovenCount)
		}
	})
}

// A real traced process makes each open-family syscall itself; every file it
// opened must be in its recorded materials. open_by_handle_at needs
// CAP_DAC_READ_SEARCH in the initial namespace, so unprivileged it fails
// and only the handler test above covers it.
func TestEveryOpenFamilySyscallIsRecordedFromATracedProcess(t *testing.T) {
	keepBuildPrivileged(t) // open_by_handle_at needs CAP_DAC_READ_SEARCH
	if os.Getenv("OPEN_FAMILY_HELPER_DIR") != "" {
		t.Skip("helper process")
	}
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	// ptrace refuses openat2 by default (#14151); allowed, it must be recorded.
	t.Setenv(EnvVarPtraceOpenat2, "allow")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range openFamilyNames() {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OPEN_FAMILY_HELPER_DIR", dir)
	rc, err := runAutoTraced(t, dir, []string{os.Args[0], "-test.run=^TestOpenFamilyHelper$", "-test.count=1"})
	if err != nil {
		t.Fatalf("traced helper: %v", err)
	}
	for _, name := range openFamilyNames() {
		t.Run(name, func(t *testing.T) {
			if _, err := os.Stat(filepath.Join(dir, name+".eperm")); err == nil {
				t.Skipf("%s failed in the helper (it needs CAP_DAC_READ_SEARCH); the handler test covers it", name)
			}
			path := filepath.Join(dir, name)
			for i := range rc.Processes {
				if _, ok := rc.Processes[i].OpenedFiles[path]; ok {
					return
				}
			}
			t.Errorf("the traced helper's %s of %s is in no process's OpenedFiles", name, path)
		})
	}
}

// TestOpenFamilyHelper is the traced process: it opens one file per
// open-family syscall, each with that syscall itself, and reads it.
func TestOpenFamilyHelper(t *testing.T) {
	dir := os.Getenv("OPEN_FAMILY_HELPER_DIR")
	if dir == "" {
		t.Skip("run by TestEveryOpenFamilySyscallIsRecordedFromATracedProcess")
	}
	for _, name := range openFamilyNames() {
		fd, err := openFamilyOpen(name, filepath.Join(dir, name))
		if err != nil && name == "open_by_handle_at" { // EPERM unprivileged; a filesystem may also refuse handles
			_ = os.WriteFile(filepath.Join(dir, name+".eperm"), []byte(err.Error()), 0o600)
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name != "creat" {
			var b [64]byte
			_, _ = unix.Read(fd, b[:])
		}
		_ = unix.Close(fd)
	}
}

// openFamilyOpenCommon opens path with the named syscall both architectures
// have; x/sys issues each one directly.
func openFamilyOpenCommon(name, path string) (int, error) {
	switch name {
	case "openat":
		return unix.Openat(unix.AT_FDCWD, path, unix.O_RDONLY, 0)
	case "openat2":
		return unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY})
	case "open_by_handle_at":
		return openByHandle(path)
	}
	return -1, unix.ENOSYS
}

// openByHandle opens path with name_to_handle_at then open_by_handle_at.
func openByHandle(path string) (int, error) {
	h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, path, 0)
	if err != nil {
		return -1, err
	}
	mnt, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(mnt) }()
	return unix.OpenByHandleAt(mnt, h, unix.O_RDONLY)
}
