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
	"crypto"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"golang.org/x/sys/unix"
)

// fifoWithNoWriter is a descriptor this process holds on a FIFO whose writer
// has gone: what the tracee held after `read _ < resume` returned and the
// test closed its end. A non-blocking open stands in for the blocking one
// that returned while the writer was still there.
func fifoWithNoWriter(t *testing.T) (path string, fd int) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "resume")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return path, fd
}

// returnsWithin runs f and fails the test if it is still running after 10s,
// then opens a writer on fifo so a stuck open returns and the binary can exit.
func returnsWithin(t *testing.T, fifo string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		// Non-blocking: a stuck reader makes it succeed, and with none the
		// open fails at once (ENXIO) rather than wait in its turn.
		if w, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
			_ = unix.Close(w)
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
		t.Fatal("waited for a writer on a FIFO the tracee read")
	}
}

// #24983: a build read a FIFO (`read _ < resume`) and the test that wrote it
// closed its end at once. The capture pool then reopened the tracee's
// descriptor through /proc, and a read-only open of a FIFO with no writer
// waits for one (fifo(7)), so the capture, the pipeline drain and the trace
// waited forever. The capture must return at once, with no handle.
func TestCaptureFileForLaterHashDoesNotWaitOnAFIFOWithNoWriter(t *testing.T) {
	fifo, fd := fifoWithNoWriter(t)
	var f *os.File
	var err error
	returnsWithin(t, fifo, func() {
		f, err = CaptureFileForLaterHash(uint32(os.Getpid()), int32(fd)) //nolint:gosec // a pid and a descriptor fit
	})
	if f != nil {
		_ = f.Close()
		t.Fatal("a FIFO was captured as a file to hash")
	}
	if err != nil {
		t.Fatalf("a FIFO gave %v, want no capture and no error", err)
	}
}

// The hasher's own /proc reopen is the same open: with the name gone (or the
// descriptor reused for a FIFO) nothing stops it before the open, so it must
// not wait either, and a FIFO is never hashed.
func TestHashOpenatEventDoesNotWaitOnAFIFOWithNoWriter(t *testing.T) {
	fifo, fd := fifoWithNoWriter(t)
	ev := &OpenatEvent{PID: uint32(os.Getpid()), FD: int32(fd), Path: filepath.Join(t.TempDir(), "gone")} //nolint:gosec // as above
	var res HashResult
	returnsWithin(t, fifo, func() {
		res = HashOpenatEvent(ev, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
	})
	if res.Status == TOCTOUStable || len(res.Digest) != 0 {
		t.Fatalf("a FIFO was hashed: %+v", res)
	}
}

// A regular file is still captured, and the handle reads like any other
// (the non-blocking open is not left on it).
func TestCaptureFileForLaterHashStillCapturesARegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(path) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = src.Close() })
	f, err := CaptureFileForLaterHash(uint32(os.Getpid()), int32(src.Fd())) //nolint:gosec // as above
	if err != nil || f == nil {
		t.Fatalf("a regular file gave f=%v err=%v, want a handle", f, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	// Read the flags through SyscallConn: Fd() would itself clear O_NONBLOCK.
	rc, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var flags int
	if cerr := rc.Control(func(fd uintptr) { flags, err = unix.FcntlInt(fd, unix.F_GETFL, 0) }); cerr != nil || err != nil {
		t.Fatal(cerr, err)
	}
	if flags&unix.O_NONBLOCK != 0 {
		t.Error("the captured handle is left non-blocking")
	}
	b := make([]byte, 64)
	n, err := f.Read(b)
	if err != nil || string(b[:n]) != "content\n" {
		t.Fatalf("read %q, %v from the captured handle", b[:n], err)
	}
}
