// jade:ring merge-queue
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

// A denied open is not a lost open. The witness counts at vfs_open's return,
// so an open the kernel refused (an LSM, or fanotify's FAN_OPEN_PERM, which
// runs inside security_file_open before 6.8 and after it since) opened
// nothing and counts nothing: it must not become an opens-unrecorded gap nor
// fail --require-zero-drops. The test is
// its own fanotify permission listener on the tracee's directory, denying one
// name; the tracee's raw open(2) of it fails with EPERM while its raw open(2)
// of another file succeeds and is the one unrecorded open.

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const openWitnessDeniedEnv = "COMMANDRUN_TEST_OPEN_WITNESS_DENIED_DIR"

func init() {
	if dir := os.Getenv(openWitnessDeniedEnv); dir != "" {
		os.Exit(openWitnessDeniedTracee(dir))
	}
}

// openWitnessDeniedTracee makes a raw open(2) of dir/denied, which the
// listener refuses (exit 11 unless it fails with EPERM), then a raw open(2)
// of dir/open, which must succeed (exit 12 otherwise).
func openWitnessDeniedTracee(dir string) int {
	p, _ := syscall.BytePtrFromString(filepath.Join(dir, "denied"))
	r, _, e := syscall.Syscall(sysOpenNr, uintptr(unsafe.Pointer(p)), unix.O_RDONLY, 0)
	if e != unix.EPERM {
		if e == 0 {
			_ = unix.Close(int(r))
		}
		return 11
	}
	p, _ = syscall.BytePtrFromString(filepath.Join(dir, "open"))
	r, _, e = syscall.Syscall(sysOpenNr, uintptr(unsafe.Pointer(p)), unix.O_RDONLY, 0)
	if e != 0 {
		return 12
	}
	_ = unix.Close(int(r))
	return 0
}

// denyOpensNamed answers every FAN_OPEN_PERM event on dir from this process:
// FAN_DENY for a file called name, FAN_ALLOW for the rest. The group is
// non-blocking and read through the runtime poller, so closing it (the
// returned func) wakes the reader; a raw blocking read would not notice.
func denyOpensNamed(t *testing.T, dir, name string) (stop func()) {
	t.Helper()
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		t.Skipf("fanotify permission events unavailable: %v", err)
	}
	if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD, unix.FAN_OPEN_PERM|unix.FAN_EVENT_ON_CHILD, unix.AT_FDCWD, dir); err != nil {
		_ = unix.Close(fd)
		t.Skipf("FAN_OPEN_PERM mark on %s: %v", dir, err)
	}
	group := os.NewFile(uintptr(fd), "fanotify")
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64*1024)
		const metaLen = int(unsafe.Sizeof(unix.FanotifyEventMetadata{}))
		for {
			n, err := group.Read(buf)
			if err != nil {
				return // the group is closed
			}
			for off := 0; off+metaLen <= n; {
				var m unix.FanotifyEventMetadata
				_ = binary.Read(bytes.NewReader(buf[off:off+metaLen]), binary.LittleEndian, &m)
				if m.Event_len == 0 {
					break
				}
				if m.Fd >= 0 {
					resp := unix.FanotifyResponse{Fd: m.Fd, Response: unix.FAN_ALLOW}
					if target, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(m.Fd))); err == nil && filepath.Base(target) == name {
						resp.Response = unix.FAN_DENY
					}
					_, _ = group.Write((*[unsafe.Sizeof(resp)]byte)(unsafe.Pointer(&resp))[:])
					_ = unix.Close(int(m.Fd))
				}
				off += int(m.Event_len)
			}
		}
	}()
	return func() {
		_ = group.Close()
		<-done
	}
}

// A tracee's open(2) the kernel refused inside security_file_open is not
// counted by the witness: one unrecorded open (the one that succeeded), and
// the trace never calls a denied open a loss.
func TestEBPFDeniedOpenIsNotWitnessedAsUnrecorded(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("open(2) exists on amd64 only")
	}
	dir := t.TempDir()
	for _, name := range []string{"denied", "open"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	real, _ := filepath.EvalSymlinks(dir)
	stop := denyOpensNamed(t, real, "denied")
	defer stop()
	t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", openCaptureSkip)
	// The witness tests need open(2) and creat(2) unhooked. The fexit and raw
	// tracepoint ranks hook them, so force the kretprobe rank (CILOCK_OPEN_CAPTURE),
	// whose open and creat kprobes the skip list removes.
	t.Setenv("CILOCK_OPEN_CAPTURE", "3")
	rc := ebpfRace(t, openWitnessDeniedEnv, real)
	if rc.ExitCode != 0 {
		t.Fatalf("tracee exit %d (11: the denied open did not fail with EPERM, 12: the allowed open failed)", rc.ExitCode)
	}
	assertWitness(t, rc, 1, false)
}
