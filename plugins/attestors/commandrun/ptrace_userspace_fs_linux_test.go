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
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A guard that cannot open the magic link knows nothing about the file, and
// the caller's next step (a stat) would ask the file's filesystem. Only "no
// such descriptor" is a no: every later step fails the same way, in procfs.
func TestServedOnOpenErrorIsUnsafeUnlessTheLinkIsGone(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{unix.ENOENT, false},
		{fmt.Errorf("open: %w", unix.ENOENT), false},
		{unix.EMFILE, true},
		{unix.ENFILE, true},
		{unix.ENOMEM, true},
		{unix.EACCES, true},
		{unix.ESRCH, true},
	} {
		if got := servedOnOpenError(tc.err); got != tc.want {
			t.Errorf("servedOnOpenError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// The guard's open fails with EMFILE when the tracer is out of descriptors.
// That says nothing about the file, so the guard must answer served.
func TestServedByUserspaceAtEMFILESaysServed(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	link := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd())
	if servedByUserspace(os.Getpid(), link) {
		t.Fatalf("a temp file on a kernel filesystem came out userspace-served")
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	// Fill the table up to a soft limit just above what is open now.
	var held []int
	defer func() {
		for _, fd := range held {
			_ = unix.Close(fd)
		}
		_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &lim)
	}()
	low := lim
	low.Cur = uint64(f.Fd()) + 64
	if low.Cur > lim.Cur {
		t.Skipf("soft limit %d too low to test under", lim.Cur)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	for {
		fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			break
		}
		held = append(held, fd)
	}
	if !servedByUserspace(os.Getpid(), link) {
		t.Fatalf("with no descriptor free the guard said kernel-served: the caller's stat would ask the file's filesystem")
	}
}

// fuseFixture skips without a way to mount FUSE, and returns a resolved
// directory to mount under. Resolved now: once mounted, nothing here may
// look below a mount nobody serves (a lookup would wait forever, #15610).
func fuseFixture(t *testing.T) string {
	t.Helper()
	if unix.Access("/dev/fuse", unix.R_OK|unix.W_OK) != nil {
		t.Skip("no usable /dev/fuse")
	}
	if _, err := exec.LookPath("fusermount3"); err != nil && os.Geteuid() != 0 {
		t.Skip("no fusermount3, and not root to mount FUSE directly")
	}
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return parent
}

// testMount is a FUSE file system nobody serves. Anything that asks it
// anything waits until its connection is aborted, so every check against it
// runs under a deadline (within), and releasing it aborts the connection
// first: a run that goes red by hanging fails in seconds and leaves no
// mount behind.
type testMount struct {
	dir  string
	fd   int
	once sync.Once
}

// mountFuse mounts a testMount at dir, released at cleanup.
func mountFuse(t *testing.T, dir string) *testMount {
	t.Helper()
	fd, err := fuseMount(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := &testMount{dir: dir, fd: fd}
	t.Cleanup(m.release)
	return m
}

// release aborts the connection (through /sys/fs/fuse/connections when this
// process may write there, and by closing the last /dev/fuse descriptor,
// which aborts it too), which fails every request still waiting, and then
// detaches the mount.
func (m *testMount) release() {
	m.once.Do(func() {
		if conn, ok := fuseConnection(m.dir); ok {
			_ = os.WriteFile(filepath.Join("/sys/fs/fuse/connections", conn, "abort"), []byte("1"), 0o200) //nolint:gosec // G306: a sysfs control file
		}
		_ = unix.Close(m.fd)
		fuseUnmount(m.dir)
	})
}

// fuseConnection is the /sys/fs/fuse/connections entry of the mount at dir:
// its device's minor number, from this process's mountinfo.
func fuseConnection(dir string) (string, bool) {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", false
	}
	for _, l := range strings.Split(string(raw), "\n") {
		f := strings.Fields(l)
		if len(f) > 4 && f[4] == dir {
			if _, minor, ok := strings.Cut(f[2], ":"); ok {
				return minor, true
			}
		}
	}
	return "", false
}

// fuseDeadline bounds one check against a testMount: far under go test's
// 30-minute alarm.
const fuseDeadline = 20 * time.Second

// within runs check; if it has not returned by fuseDeadline it is waiting on
// m, so m is released (which wakes it) and the test fails.
func (m *testMount) within(t *testing.T, what string, check func() bool) bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() { done <- check() }()
	select {
	case ok := <-done:
		return ok
	case <-time.After(fuseDeadline):
		m.release()
		<-done
		t.Fatalf("%s waited %s on a FUSE mount nobody serves: something asked it a request", what, fuseDeadline)
		return false
	}
}

// lands walks path as tracee pid sees it, through pid's root, the way the
// stop thread does, and reports whether the walk stopped on a
// userspace-served mount, under m's deadline.
func (m *testMount) lands(t *testing.T, pid int, path string) bool {
	t.Helper()
	return m.within(t, "the walk of "+path, func() bool {
		_, w := resolveForTracee(pid, fmt.Sprintf("/proc/%d/root", pid), path)
		return w == walkUnnameable
	})
}

// landsBare is lands with no mount in place: nothing to wait on.
func landsBare(pid int, path string) bool {
	_, w := resolveForTracee(pid, fmt.Sprintf("/proc/%d/root", pid), path)
	return w == walkUnnameable
}

func fuseLines() []string {
	raw, _ := os.ReadFile("/proc/self/mountinfo")
	var fuse []string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.Contains(l, "fuse") {
			fuse = append(fuse, l)
		}
	}
	return fuse
}

// A FUSE mount made after the namespace's table was cached is seen by the
// next walk step, and is gone after the unmount.
func TestUserspaceMountAfterTheTableIsCached(t *testing.T) {
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	if landsBare(pid, mnt) {
		t.Fatalf("%s lands on a userspace mount before anything was mounted", mnt)
	}
	m := mountFuse(t, mnt)
	if !m.lands(t, pid, mnt) {
		t.Fatalf("%s: the FUSE mount made after the table was cached is invisible to the walk\nfuse lines %q", mnt, fuseLines())
	}
	m.release()
	if landsBare(pid, mnt) {
		t.Fatalf("%s: still userspace after the unmount", mnt)
	}
	// The table is still good for everything else: this test binary is on a
	// kernel filesystem.
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	if servedByUserspace(pid, exe) {
		efd, err := unix.Open(exe, unix.O_PATH|unix.O_CLOEXEC, 0)
		id, idOK := -1, false
		if err == nil {
			id, idOK = mountIDOf(pid, efd)
			_ = unix.Close(efd)
		}
		tab, ok := mountsOf(pid, false)
		user, known := tab.ids[id]
		t.Fatalf("after the unmount the test binary came out userspace-served: open %v, mnt_id %d (%v), table ok %v, known %v, user %v, %d ids",
			err, id, idOK, ok, known, user, len(tab.ids))
	}
}

// Renaming a directory above a mount moves the mount with it and changes no
// mount table (no poll report). The walk asks by mount, not by name, so the
// renamed path still lands on FUSE.
func TestUserspaceMountUnderARenamedDirectory(t *testing.T) {
	parent := fuseFixture(t)
	a, b := filepath.Join(parent, "a"), filepath.Join(parent, "b")
	if err := os.MkdirAll(filepath.Join(a, "mnt"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuse(t, filepath.Join(a, "mnt"))
	pid := os.Getpid()
	if !m.lands(t, pid, filepath.Join(a, "mnt")) {
		t.Fatalf("%s/mnt: not userspace\nfuse lines %q", a, fuseLines())
	}
	if err := os.Rename(a, b); err != nil {
		t.Fatal(err)
	}
	m.dir = filepath.Join(b, "mnt") // release finds it where it now is
	if !m.lands(t, pid, filepath.Join(b, "mnt")) {
		t.Fatalf("%s/mnt: after renaming %s to %s the FUSE mount under it is invisible to the walk\nfuse lines %q", b, a, b, fuseLines())
	}
}

// The cache holds a descriptor number. When something else in the process
// closes that number and the number is reused, poll on the impostor reports
// no change: the cache must notice it no longer holds its file, or a FUSE
// mount made afterwards could be missed.
func TestUserspaceMountAfterTheCachedDescriptorWasStolen(t *testing.T) {
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	if _, ok := mountsOf(pid, false); !ok {
		t.Fatal("no mount table for this process")
	}
	key, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", pid))
	if err != nil {
		t.Fatal(err)
	}
	mountTables.Lock()
	e := mountTables.byKey[key]
	mountTables.Unlock()
	if e == nil {
		t.Fatal("the table was not cached")
	}
	// Steal the number: close it and put /dev/null in its place.
	null, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Dup3(null, e.fd, unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(null)
	stolen := e.fd
	defer func() { _ = unix.Close(stolen) }()
	m := mountFuse(t, mnt)
	if !m.lands(t, pid, mnt) {
		t.Fatalf("%s: after the cached descriptor was replaced, a new FUSE mount is invisible to the walk", mnt)
	}
	var st unix.Stat_t
	if err := unix.Fstat(stolen, &st); err != nil {
		t.Fatalf("the cache closed a descriptor number that was no longer its own: %v", err)
	}
}

// chrootChildEnv makes this test binary a child that chroots to the named
// directory, says so, and waits for its stdin to close.
const chrootChildEnv = "COMMANDRUN_CHROOT_CHILD_DIR"

// A tracee chrooted into a jail, in the tracer's own namespace, sees the
// FUSE mount at jail/mnt as /mnt, and its mountinfo leaves out what is
// outside the jail. Twice: the second jail is a fresh directory at the same
// path, with a fresh mount, after the first child, its table and its mount
// are gone.
func TestUserspaceMountSeenFromAChrootInTheSameNamespace(t *testing.T) {
	if dir := os.Getenv(chrootChildEnv); dir != "" {
		if err := unix.Chroot(dir); err != nil {
			t.Fatal(err)
		}
		if err := unix.Chdir("/"); err != nil {
			t.Fatal(err)
		}
		fmt.Println("chrooted")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("chroot needs root")
	}
	parent := fuseFixture(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	jail := filepath.Join(parent, "jail")
	for round := 1; round <= 2; round++ {
		mnt := filepath.Join(jail, "mnt")
		if err := os.MkdirAll(mnt, 0o755); err != nil {
			t.Fatal(err)
		}
		m := mountFuse(t, mnt)
		if !m.lands(t, os.Getpid(), mnt) {
			t.Fatalf("round %d: %s: not userspace for this process", round, mnt)
		}
		child := exec.Command(self, "-test.run=^TestUserspaceMountSeenFromAChrootInTheSameNamespace$", "-test.count=1") //nolint:gosec // re-exec of this test binary
		child.Env = append(os.Environ(), chrootChildEnv+"="+jail)
		stdin, err := child.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(stdout)
		chrooted := false
		for !chrooted && sc.Scan() {
			chrooted = sc.Text() == "chrooted"
		}
		got := chrooted && m.lands(t, child.Process.Pid, "/mnt")
		_ = stdin.Close()
		_ = child.Wait()
		m.release()
		if !chrooted {
			t.Fatalf("round %d: the child never chrooted: %v", round, sc.Err())
		}
		if !got {
			t.Fatalf("round %d: /mnt of a tracee chrooted to %s is a FUSE mount the walk does not see", round, jail)
		}
		if err := os.RemoveAll(jail); err != nil {
			t.Fatal(err)
		}
	}
}

// The guard's answer is about the object it checked, and a sibling sharing
// the tracee's descriptor table can put another file on the number right
// after. Everything after the check goes through the pin: with a FUSE file
// dup2'ed onto the number, the pin still reaches the checked file, and
// nothing asks the FUSE server anything.
func TestPinnedObjectSurvivesADup2OntoItsNumber(t *testing.T) {
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(filepath.Dir(mnt), "kernel")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var want unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &want); err != nil {
		t.Fatal(err)
	}
	num := int(f.Fd())
	pin, ok, served := pinKernelServed(os.Getpid(), fmt.Sprintf("/proc/self/fd/%d", num))
	if !ok || served {
		t.Fatalf("a temp file: ok %v served %v, want pinned and kernel-served", ok, served)
	}
	defer func() { _ = unix.Close(pin) }()
	m := mountFuse(t, mnt)
	fuseRoot, err := unix.Open(mnt, unix.O_PATH|unix.O_CLOEXEC, 0) // lands on the mount, asks it nothing
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fuseRoot) }()
	if err := unix.Dup3(fuseRoot, num, unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	var got unix.Stat_t
	if !m.within(t, "a stat through the pin", func() bool { return unix.Stat(pinnedLink(pin), &got) == nil }) {
		t.Fatal("stat through the pin failed")
	}
	if got.Dev != want.Dev || got.Ino != want.Ino {
		t.Fatalf("the pin reached dev %d ino %d after the dup2, want the checked file's dev %d ino %d", got.Dev, got.Ino, want.Dev, want.Ino)
	}
}

// A relative exec'd name is walked from the tracee's cwd with its components
// as given. "link/../script" with link -> <fuse>/dir runs through the FUSE
// mount (the kernel resolves the link before the ".."), so the guard must
// say served; cleaning the name first would check cwd/script instead.
//
// The tracee is a stand-in whose cwd is work, never this process: /proc/<pid>/cwd
// is the thread-group leader's, and an earlier test can leave the leader on an
// fs of its own that a chdir here does not move (#14020). Resolved from such a
// leader both names miss, so the first check passed vacuously and the second
// failed (#15707).
func TestRelativeExecNameIsWalkedNotCleaned(t *testing.T) {
	parent := fuseFixture(t)
	mnt := filepath.Join(parent, "mnt")
	work := filepath.Join(parent, "work")
	for _, d := range []string{mnt, work} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(work, "script"), []byte("#!/bin/sh\n"), 0o700); err != nil { //nolint:gosec // G306: a test script
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(mnt, "dir"), filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	pid, _ := standInTracee(t, work, waitScript)
	// The same name without the link is a plain kernel file: the walk from
	// the tracee's cwd reaches it. Checked first, so the served answer below
	// cannot come from a cwd the walk never found.
	pin, served := programServed(pid, "script")
	if served || pin < 0 {
		t.Fatalf("script from %s: pin %d served %v, want a kernel-served pin", work, pin, served)
	}
	_ = unix.Close(pin)
	m := mountFuse(t, mnt)
	m.within(t, "the walk of link/../script", func() bool {
		pin, served = programServed(pid, "link/../script")
		if !served {
			_ = unix.Close(pin)
		}
		return true
	})
	if !served {
		t.Fatalf("link/../script from %s, with link into a FUSE mount, came out kernel-served", work)
	}
	// Still a kernel file with the mount in place.
	pin, served = programServed(pid, "script")
	if served || pin < 0 {
		t.Fatalf("script from %s with %s mounted: pin %d served %v, want a kernel-served pin", work, mnt, pin, served)
	}
	_ = unix.Close(pin)
}

// The exec'd name is stat'ed and read through the object its walk checked.
// A FUSE mount made over one of the name's directories after the check, by a
// tracee that runs meanwhile, must change nothing: the pin still reaches the
// checked file, and nothing asks the FUSE server anything.
func TestExecNameIsReadThroughTheCheckedObjectAfterAMountOverItsDirectory(t *testing.T) {
	parent := fuseFixture(t)
	dir := filepath.Join(parent, "a")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o700); err != nil { //nolint:gosec // G306: a test script
		t.Fatal(err)
	}
	var want unix.Stat_t
	if err := unix.Stat(script, &want); err != nil {
		t.Fatal(err)
	}
	pin, served := programServed(os.Getpid(), script)
	if served || pin < 0 {
		t.Fatalf("%s: pin %d served %v, want a kernel-served pin", script, pin, served)
	}
	defer func() { _ = unix.Close(pin) }()
	m := mountFuse(t, dir) // over the script's directory, after the check
	var got unix.Stat_t
	if !m.within(t, "a stat through the exec name's pin", func() bool { return unix.Stat(pinnedLink(pin), &got) == nil }) {
		t.Fatal("stat through the pin failed")
	}
	if got.Dev != want.Dev || got.Ino != want.Ino {
		t.Fatalf("the pin reached dev %d ino %d after the mount, want the checked script's dev %d ino %d", got.Dev, got.Ino, want.Dev, want.Ino)
	}
}

// A walk through a magic link carries on from the object the link names,
// checked by identity, in one walk: with the directory a descriptor names
// renamed away and another made at its old path, a name under the link
// resolves to the renamed directory, never to the replacement.
func TestAMagicLinkWalkCarriesOnFromTheObjectNotItsOldName(t *testing.T) {
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	orig, moved := filepath.Join(parent, "d"), filepath.Join(parent, "moved")
	if err := os.Mkdir(orig, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orig, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dfd, err := unix.Open(orig, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dfd) }()
	if err := os.Rename(orig, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(orig, 0o755); err != nil { // the replacement, at the old name
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orig, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	got, w := resolveForTracee(pid, "", fmt.Sprintf("/proc/%d/fd/%d/f", pid, dfd))
	if w != walkResolved {
		t.Fatalf("the walk through the magic link: %v", w)
	}
	if want := filepath.Join(moved, "f"); got != want {
		t.Fatalf("resolved %q, want %q (the object the descriptor names, not the replacement at its old name)", got, want)
	}
}
