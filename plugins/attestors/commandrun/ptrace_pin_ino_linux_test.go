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
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// A descriptor the tracee closed and reused for a pipe (or socket, or
// eventfd) is not the file its open event names, and the pin's own fdinfo
// says so without the mount table: pipefs is on no mountinfo, and each such
// lookup used to read the whole table afresh (61% of cilock's CPU on a
// Gradle build in a container, and an overflowing events ring).
func TestPinKernelServedInoRefusesAnotherFileWithoutTheMountTable(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "named"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(p[0]); _ = unix.Close(p[1]) }()
	if _, ino, ok := fdinfoOf(os.Getpid(), p[0]); !ok || ino == 0 {
		t.Skip("this kernel's fdinfo has no ino line (before 5.14): the mount table answers, as before")
	}

	lookups := 0
	servedByMountIDHook = func() { lookups++ }
	t.Cleanup(func() { servedByMountIDHook = nil })

	pid := uint32(os.Getpid())                                                     //nolint:gosec // a pid fits uint32
	ev := &ebpf.OpenatEvent{PID: pid, TGID: pid, Ino: st.Ino, Dev: uint64(st.Dev)} //nolint:unconvert // Dev is uint32 on some arches
	if name, ok := pinnedFDName(ev, fmt.Sprintf("/proc/self/fd/%d", p[0])); ok {
		t.Fatalf("a pipe on the event's descriptor was named %q as the event's file", name)
	}
	if lookups != 0 {
		t.Errorf("the mount table was consulted %d times for an object that is not the event's file", lookups)
	}

	// The event's own file is still named, after one lookup.
	name, ok := pinnedFDName(ev, fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if want, _ := filepath.EvalSymlinks(f.Name()); !ok || name != want {
		t.Fatalf("the event's file: named %q ok %v, want %q", name, ok, want)
	}
	if lookups != 1 {
		t.Errorf("the event's file took %d mount-table lookups, want 1", lookups)
	}
}
