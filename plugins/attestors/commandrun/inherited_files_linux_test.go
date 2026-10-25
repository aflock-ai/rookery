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

package commandrun

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The descriptors a child inherits are this process's descriptors above
// stdio without close-on-exec. Each regular file among them is listed with
// its access mode; a close-on-exec file and a pipe are not.
func TestInheritedFiles(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "input.bin")
	out := filepath.Join(dir, "output.bin")
	private := filepath.Join(dir, "private.bin")
	for _, p := range []string{in, private} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	open := func(p string, flags int) int {
		fd, err := unix.Open(p, flags, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	inFd := open(in, unix.O_RDONLY)
	outFd := open(out, unix.O_WRONLY|unix.O_CREAT)
	open(private, unix.O_RDONLY|unix.O_CLOEXEC)
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(p[0]); _ = unix.Close(p[1]) })

	got := strings.Join(inheritedFiles(), "\n")
	for _, want := range []string{
		fmt.Sprintf("%s (fd %d, read)", in, inFd),
		fmt.Sprintf("%s (fd %d, write)", out, outFd),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("inherited files %q do not list %q", got, want)
		}
	}
	if strings.Contains(got, private) {
		t.Errorf("a close-on-exec file is listed as inherited: %q", got)
	}
	if strings.Contains(got, "pipe:") {
		t.Errorf("a pipe is listed as an inherited file: %q", got)
	}
}
