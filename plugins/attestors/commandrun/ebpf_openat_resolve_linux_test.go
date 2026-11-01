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
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// After a symlink, `..` climbs out of the link's target: link/../input is
// other/input when link points at other/sub. A lexical join (filepath.Join
// cleans) names ws/input, another file. The recorded name must be the file
// the kernel opened, never a lexical guess.
func TestResolveOpenatPathDoesNotCleanDotDotLexically(t *testing.T) {
	ws := t.TempDir()
	for _, d := range []string{"other/sub"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("other/sub", filepath.Join(ws, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "input"), []byte("wrong"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "other", "input"), []byte("right"), 0o644); err != nil {
		t.Fatal(err)
	}
	dirfd, err := unix.Open(ws, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dirfd) }()
	const rel = "link/../input"
	fd, err := unix.Openat(dirfd, rel, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()

	me := uint32(os.Getpid()) //nolint:gosec // G115: pid fits u32
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	// With the opened inode in the event, the descriptor names the file
	// exactly, as the ptrace tracer records a `..` open (resolveTraceePath).
	ident := &ebpf.OpenatEvent{PID: me, TGID: me, NsTGID: me, Dirfd: int32(dirfd), FD: int32(fd), Path: rel, Ino: st.Ino, Dev: uint64(st.Dev)} //nolint:gosec,unconvert // G115; Dev is uint32 on some arches
	if got, want := resolvedPath(ident), recordedPath(filepath.Join(ws, "other", "input")); got != want {
		t.Errorf("with the opened inode: resolveOpenatPath(%q) = %q, want %q", rel, got, want)
	}
	// A helper whose cwd is ws stands for the tracee: /proc/<pid>/cwd is
	// read per process, and this test process's own cwd can differ from
	// what os.Chdir set when another test unshared CLONE_FS on its main
	// thread (the mount-namespace tests do).
	helper := exec.Command("sleep", "30")
	helper.Dir = ws
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = helper.Process.Kill(); _ = helper.Wait() })
	hp := uint32(helper.Process.Pid) //nolint:gosec // G115: pid fits u32
	for _, ev := range []*ebpf.OpenatEvent{
		{PID: me, TGID: me, NsTGID: me, Dirfd: int32(dirfd), FD: -1, Path: rel}, //nolint:gosec // G115: fd fits int32
		{PID: hp, TGID: hp, NsTGID: hp, Dirfd: atFDCWD, FD: -1, Path: rel},
	} {
		got := resolvedPath(ev)
		if got == "" {
			t.Fatalf("dirfd %d: resolveOpenatPath(%q) resolved nothing", ev.Dirfd, rel)
		}
		gi, err := os.Stat(osPath(got))
		if err != nil {
			t.Fatalf("dirfd %d: resolved %q names nothing: %v", ev.Dirfd, got, err)
		}
		want, _ := os.Stat(filepath.Join(ws, "other", "input"))
		if !os.SameFile(gi, want) {
			t.Errorf("dirfd %d: resolveOpenatPath(%q) = %q, not the file the kernel opened (%s)", ev.Dirfd, rel, got, filepath.Join(ws, "other", "input"))
		}
	}
}

// An event's PID is kernel-global; in a nested pid namespace /proc shows the
// namespace's numbers, so /proc/<global pid> is another process or nothing.
// The header's NsTGID is the number this /proc knows the task by. Simulated
// here by an event whose PID names another live process (cwd elsewhere) and
// whose NsTGID names the task (another helper): the cwd joined must be its.
func TestResolveOpenatPathReadsProcByNamespacePid(t *testing.T) {
	start := func(dir string) uint32 {
		cmd := exec.Command("sleep", "30")
		cmd.Dir = dir
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return uint32(cmd.Process.Pid) //nolint:gosec // G115
	}
	other, mine := t.TempDir(), t.TempDir()
	global, local := start(other), start(mine)
	ev := &ebpf.OpenatEvent{PID: global, TGID: global, NsTGID: local, Dirfd: atFDCWD, FD: -1, Path: "x.c"}
	if got, want := resolvedPath(ev), recordedPath(filepath.Join(mine, "x.c")); got != want {
		t.Errorf("resolveOpenatPath = %q, want %q: /proc was read by the global pid, which names another process here", got, want)
	}
}

// The tracee can close its descriptor and open another file on the number
// while the resolver checks it. The name returned must be the file whose
// identity was checked, never the replacement (Codex on #16372).
func TestOpenedFDPathNamesTheCheckedFileWhenTheDescriptorIsReplaced(t *testing.T) {
	dir := t.TempDir()
	orig, repl := filepath.Join(dir, "orig"), filepath.Join(dir, "replacement")
	for _, p := range []string{orig, repl} {
		if err := os.WriteFile(p, []byte(p), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(orig, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	other, err := unix.Open(repl, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(other) }()
	openedFDPathGate = func() {
		if err := unix.Dup3(other, fd, unix.O_CLOEXEC); err != nil {
			t.Errorf("dup3: %v", err)
		}
	}
	t.Cleanup(func() { openedFDPathGate = nil })

	me := uint32(os.Getpid())                                                                                                                  //nolint:gosec // G115: pid fits u32
	ev := &ebpf.OpenatEvent{PID: me, TGID: me, NsTGID: me, Dirfd: atFDCWD, FD: int32(fd), Path: "x/../orig", Ino: st.Ino, Dev: uint64(st.Dev)} //nolint:gosec,unconvert // G115; Dev is uint32 on some arches
	got, ok := openedFDPath(ev)
	if ok && got != recordedPath(orig) {
		t.Fatalf("openedFDPath = %q: the replacement's name for the checked file %q", got, orig)
	}
}

// resolvedPath is resolveOpenatPath's path, failing nothing on ambiguity.
func resolvedPath(ev *ebpf.OpenatEvent) string {
	p, _ := resolveOpenatPath(ev)
	return p
}

// unsharedThread starts a thread of this process, not the leader, that has
// unshare(CLONE_FS)'d and moved to dir, and returns its tid.
func unsharedThread(t *testing.T, dir string) int {
	t.Helper()
	return onOwnThread(t, func() error {
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			return fmt.Errorf("unshare(CLONE_FS): %w", err)
		}
		return unix.Chdir(dir)
	})
}

// onOwnThread runs fn on a thread of this process that is not the leader and
// returns its tid. The thread is held until the test ends and then exits
// locked, so the runtime never reuses a thread fn changed.
func onOwnThread(t *testing.T, fn func() error) int {
	t.Helper()
	tid, held := make(chan int), make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	// The thread must not be the leader: its cwd is what /proc/<tgid>/cwd
	// shows. A goroutine that locks the main thread holds it, so the next
	// one gets another thread.
	id := 0
	for attempt := 0; attempt < 2 && id == 0; attempt++ {
		go func() {
			runtime.LockOSThread()
			self := unix.Gettid()
			if self == os.Getpid() {
				held <- struct{}{}
				<-done
				return
			}
			if err := fn(); err != nil {
				t.Errorf("thread setup: %v", err)
				tid <- -1
				return
			}
			tid <- self
			<-done
		}()
		select {
		case id = <-tid:
		case <-held:
		}
	}
	if id <= 0 {
		t.Fatalf("no thread other than the leader to unshare (got %d)", id)
	}
	return id
}

// A thread can leave the process's cwd with unshare(CLONE_FS): its relative
// opens resolve against its own cwd, which /proc/<tgid>/cwd (the leader's)
// does not show. The resolver must read the opening thread's (Codex on
// #16372).
func TestResolveOpenatPathReadsTheOpeningThreadsCwd(t *testing.T) {
	dir := t.TempDir()
	id := unsharedThread(t, dir)
	me := uint32(os.Getpid())                                                                           //nolint:gosec // G115: pid fits u32
	ev := &ebpf.OpenatEvent{PID: uint32(id), TGID: me, NsTGID: me, Dirfd: atFDCWD, FD: -1, Path: "x.c"} //nolint:gosec // G115
	if got, want := resolvedPath(ev), recordedPath(filepath.Join(dir, "x.c")); got != want {
		t.Errorf("resolveOpenatPath = %q, want %q: the leader's cwd, not the opening thread's", got, want)
	}
}

// In a nested pid namespace the header names the thread group, not the
// thread, and a non-leader thread may have its own cwd or descriptor table,
// or have exited with it (Codex on #16372). Such an open is named only
// through the descriptor it returned, checked against the event's inode, and
// is otherwise left as the build gave it, with no fallback to a cached cwd.
// Simulated by events whose global tgid differs from their namespace tgid
// (this process).
func TestResolveOpenatPathInANestedNamespaceNamesAThreadOnlyThroughItsDescriptor(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input")
	if err := os.WriteFile(input, []byte("in"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(input, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	const global = 1 << 30    // no such tgid: the namespace's numbers are not the event's
	me := uint32(os.Getpid()) //nolint:gosec // G115: pid fits u32
	ev := &ebpf.OpenatEvent{PID: global + 1, TGID: global, NsTGID: me, Dirfd: atFDCWD, FD: -1, Path: "input"}
	if got, amb := resolveOpenatPath(ev); !amb || got != "" {
		t.Errorf("no descriptor: resolveOpenatPath = %q (ambiguous %v), want unresolved and ambiguous", got, amb)
	}
	ev.FD, ev.Ino, ev.Dev = int32(fd), st.Ino, uint64(st.Dev) //nolint:gosec,unconvert // G115; Dev is uint32 on some arches
	if got, amb := resolveOpenatPath(ev); amb || got != recordedPath(input) {
		t.Errorf("through the descriptor: resolveOpenatPath = %q (ambiguous %v), want %q", got, amb, input)
	}
}

// A thread with its own cwd can open, then exit before its event is handled:
// its /proc entry is gone and the cached cwd is the leader's. The open is
// left as the build gave it (Codex on #16372).
func TestResolveOpenatPathRefusesAThreadThatExitedFirst(t *testing.T) {
	me := uint32(os.Getpid()) //nolint:gosec // G115: pid fits u32
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	id := 0
	for attempt := 0; attempt < 2 && id == 0; attempt++ {
		gone := make(chan int)
		go func() {
			runtime.LockOSThread() // never unlocked: the thread exits with the goroutine
			self := unix.Gettid()
			if self == int(me) {
				gone <- 0
				<-hold // the leader is held, so the next goroutine gets another thread
				return
			}
			if err := unix.Unshare(unix.CLONE_FS); err != nil {
				t.Errorf("unshare(CLONE_FS): %v", err)
			}
			gone <- self
		}()
		id = <-gone
	}
	if id == 0 {
		t.Fatal("no thread other than the leader")
	}
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d/task/%d", me, id)); os.IsNotExist(err) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ev := &ebpf.OpenatEvent{PID: uint32(id), TGID: me, NsTGID: me, Dirfd: atFDCWD, FD: -1, Path: "x.c"} //nolint:gosec // G115
	if got, amb := resolveOpenatPath(ev); !amb || got != "" {
		t.Errorf("resolveOpenatPath = %q (ambiguous %v), want unresolved and ambiguous: the opener is gone", got, amb)
	}
}
