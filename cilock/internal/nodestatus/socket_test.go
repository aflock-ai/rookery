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

//go:build unix

// jade:ring local

package nodestatus

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// shortRoot is under /tmp: a unix socket path is limited to about 104 bytes,
// and t.TempDir on macOS is longer than that.
func shortRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ns")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func listen(t *testing.T, path string) *net.UnixListener {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func TestSocketFactListening(t *testing.T) {
	root := shortRoot(t)
	r := Reader{Root: root, RootUID: os.Getuid()}
	ln := listen(t, filepath.Join(root, "run", "n.sock"))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	f := r.Socket("node_sock", "/run/n.sock")
	if f.State != StateListening {
		t.Fatalf("state %q why %q, want listening", f.State, f.Why)
	}
	if v, _ := evidence(f, "path"); v != "/run/n.sock" {
		t.Errorf("path %q: the host path, not the test root, is what the user can ls", v)
	}
}

func TestSocketFactStale(t *testing.T) {
	root := shortRoot(t)
	r := Reader{Root: root, RootUID: os.Getuid()}
	ln := listen(t, filepath.Join(root, "run", "n.sock"))
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()
	if f := r.Socket("node_sock", "/run/n.sock"); f.State != StateStale {
		t.Fatalf("a socket nobody listens on is %q (why %q), want stale", f.State, f.Why)
	}
}

func TestSocketFactRegularFileIsUnsafe(t *testing.T) {
	r, root := reader(t)
	write(t, root, "/run/n.sock", "x", 0o644)
	if f := r.Socket("node_sock", "/run/n.sock"); f.State != StateUnsafe {
		t.Fatalf("a regular file at the socket path is %q, want unsafe", f.State)
	}
}

func TestSocketFactAbsent(t *testing.T) {
	r, _ := reader(t)
	if f := r.Socket("node_sock", "/run/n.sock"); f.State != StateAbsent {
		t.Fatalf("state %q, want absent", f.State)
	}
}

func TestSocketFactDialPermissionIsUnknown(t *testing.T) {
	r, _ := reader(t)
	r.Dial = func(string) error {
		return &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EACCES)}
	}
	r.Lstat = func(string) (os.FileInfo, error) { return fakeSocket{}, nil }
	f := r.Socket("node_sock", "/run/n.sock")
	if f.State != StateUnknown || !strings.Contains(f.Why, "permission denied") {
		t.Fatalf("state %q why %q, want unknown with the connect error", f.State, f.Why)
	}
	if v, ok := evidence(f, "mode"); !ok || v == "" {
		t.Error("the mode was read and must still be shown")
	}
}

func TestSocketFactLstatErrorIsUnknown(t *testing.T) {
	r, _ := reader(t)
	r.Lstat = func(string) (os.FileInfo, error) {
		return nil, &os.PathError{Op: "lstat", Path: "x", Err: syscall.EACCES}
	}
	if f := r.Socket("node_sock", "/run/n.sock"); f.State != StateUnknown {
		t.Fatalf("state %q, want unknown", f.State)
	}
}

type fakeSocket struct{}

func (fakeSocket) Name() string       { return "n.sock" }
func (fakeSocket) Size() int64        { return 0 }
func (fakeSocket) Mode() os.FileMode  { return os.ModeSocket | 0o660 }
func (fakeSocket) ModTime() time.Time { return time.Time{} }
func (fakeSocket) IsDir() bool        { return false }
func (fakeSocket) Sys() any           { return nil }
