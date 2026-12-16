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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	// Nothing decided the file's filesystem, so the trace says undecided,
	// not served by FUSE (#24816).
	_, _, served, why := pinKernelServedReason(os.Getpid(), link)
	if !served {
		t.Fatalf("with no descriptor free the guard said kernel-served: the caller's stat would ask the file's filesystem")
	}
	if why != reasonUndecidedFS {
		t.Fatalf("with no descriptor free the guard's reason is %q, want %q", why, reasonUndecidedFS)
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

// testMount is a FUSE file system nobody serves. Its listener answers INIT
// only, so a request waits on the connection where the listener sees it,
// instead of waiting for the connection to start, and every request this
// process sends is reported (asked). A check against it runs under within,
// which fails on the first report, naming the request, or at a deadline;
// releasing it aborts the connection first, so a check that asked fails in
// moments and leaves no mount behind.
type testMount struct {
	dir  string
	fd   int
	once sync.Once
	// asked carries each request this process sent, described.
	asked chan string
	// setup, while set, has the listener answer this process's GETXATTR with
	// ENODATA and its ACCESS with ENOSYS, for a test's own landing on the
	// mount (see landOn) and chdir into it (fsThreadOn).
	setup atomic.Bool
	// backing, when set, is the file the listener serves other processes as
	// f (fuseAnswer); without it their requests wait for the abort.
	backing string
	// stop ends the listener (closed by release); stopped is closed when it
	// has returned, so the descriptor is closed after its last read.
	stop, stopped chan struct{}
	wake          [2]int
}

// mountFuse mounts a testMount at dir, released at cleanup.
func mountFuse(t *testing.T, dir string) *testMount {
	t.Helper()
	return mountFuseServing(t, dir, "")
}

// mountFuseServing is mountFuse serving backing to every other process.
func mountFuseServing(t *testing.T, dir, backing string) *testMount {
	t.Helper()
	var wake [2]int
	if err := unix.Pipe2(wake[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	fd, err := fuseMount(dir)
	if err != nil {
		_, _ = unix.Close(wake[0]), unix.Close(wake[1])
		t.Fatal(err)
	}
	m := &testMount{dir: dir, fd: fd, backing: backing, asked: make(chan string, 16), stop: make(chan struct{}), stopped: make(chan struct{}), wake: wake}
	go m.listen()
	t.Cleanup(m.release)
	return m
}

// fuseOpNames names the requests a lookup, stat or open can send.
var fuseOpNames = map[uint32]string{
	fuseLookup: "LOOKUP", fuseGetattr: "GETATTR", fuseOpen: "OPEN", fuseRead: "READ",
	fuseGetxattr: "GETXATTR", 17: "STATFS", 27: "OPENDIR", fuseAccess: "ACCESS", 28: "READDIR",
}

// listen reads requests until release: answers INIT, reports each request
// this process sends, and answers another process's only when serving
// backing (else it, a desktop's mount watcher say, waits for the abort).
func (m *testMount) listen() {
	defer close(m.stopped)
	buf := make([]byte, 1<<17)
	tgids := map[uint32]int{}
	for {
		fds := []unix.PollFd{{Fd: int32(m.fd), Events: unix.POLLIN}, {Fd: int32(m.wake[0]), Events: unix.POLLIN}} //nolint:gosec // G115: descriptors
		if _, err := unix.Poll(fds, -1); err != nil && !errors.Is(err, unix.EINTR) {
			return
		}
		select {
		case <-m.stop:
			return
		default:
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, err := unix.Read(m.fd, buf)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil || n < 40 {
			return
		}
		req := buf[:n]
		op := binary.LittleEndian.Uint32(req[4:])
		unique := binary.LittleEndian.Uint64(req[8:])
		switch {
		case op == fuseInit:
			fuseReplyInit(m.fd, unique)
		case requesterTgid(tgids, binary.LittleEndian.Uint32(req[32:])) != os.Getpid():
			if m.backing != "" && op != fuseDestroy {
				fuseAnswer(m.fd, op, unique, binary.LittleEndian.Uint64(req[16:]), req[40:], m.backing)
			}
		case op == fuseGetxattr && m.setup.Load():
			fuseReply(m.fd, unique, -int32(unix.ENODATA), nil)
		case op == fuseAccess && m.setup.Load():
			// ENOSYS: the kernel stops asking and admits a chdir (fsThreadOn).
			fuseReply(m.fd, unique, -int32(unix.ENOSYS), nil)
		default:
			what := fuseOpNames[op]
			if what == "" {
				what = fmt.Sprintf("opcode %d", op)
			}
			if op == fuseGetxattr && n > 48 {
				what += " " + strings.TrimRight(string(req[48:]), "\x00")
			}
			select {
			case m.asked <- what:
			default:
			}
		}
	}
}

// landOn opens the mount's root O_PATH for a test's own use. With auditing
// on that asks for the root's security.capability (#24676), which the
// listener answers for this one call.
func (m *testMount) landOn(t *testing.T) int {
	t.Helper()
	m.setup.Store(true)
	defer m.setup.Store(false)
	fd := -1
	if !m.within(t, "the test's own O_PATH open of the mount", func() bool {
		var err error
		fd, err = unix.Open(m.dir, unix.O_PATH|unix.O_CLOEXEC, 0)
		return err == nil
	}) {
		t.Fatalf("O_PATH open of %s failed", m.dir)
	}
	return fd
}

// release stops the listener, aborts the connection (through
// /sys/fs/fuse/connections when this process may write there, and by
// closing the last /dev/fuse descriptor, which aborts it too), which fails
// every request still waiting, and then detaches the mount.
func (m *testMount) release() {
	m.once.Do(func() {
		close(m.stop)
		_, _ = unix.Write(m.wake[1], []byte{0})
		<-m.stopped
		_, _ = unix.Close(m.wake[0]), unix.Close(m.wake[1])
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

// within runs check; if this process asks m anything meanwhile, or check has
// not returned by fuseDeadline (it is waiting on m), m is released (which
// wakes it) and the test fails. A GETXATTR of security.capability is the
// kernel's audit reading an inode a lookup landed on: syscall auditing is on
// (auditd), and the landing itself asked the server (#24676).
func (m *testMount) within(t *testing.T, what string, check func() bool) bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() { done <- check() }()
	select {
	case ok := <-done:
		return ok
	case req := <-m.asked:
		m.release()
		<-done
		t.Fatalf("%s asked a FUSE mount nobody serves: %s", what, req)
		return false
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
	landed := watchLandings(t)
	defer func() { landingHook = nil }()
	unnameable := m.within(t, "the walk of "+path, func() bool {
		_, w := resolveForTracee(pid, fmt.Sprintf("/proc/%d/root", pid), path)
		return w == walkUnnameable
	})
	if slices.Contains(landed(), filepath.Base(m.dir)) {
		t.Fatalf("the walk of %s landed on the FUSE mount at %s before deciding it", path, m.dir)
	}
	return unnameable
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
	fuseRoot := m.landOn(t)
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

// The guard decides a tracee's descriptor from the tracee's fdinfo before
// it opens the descriptor's magic link: opening the link lands on the file,
// and with syscall auditing on the landing asks a FUSE server for the
// file's security.capability (#24676), from the stop thread.
func TestPinOfADescriptorOnAFUSEMountAsksNothing(t *testing.T) {
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuse(t, mnt)
	fd := m.landOn(t)
	defer func() { _ = unix.Close(fd) }()
	link := fmt.Sprintf("/proc/self/fd/%d", fd)
	landed := watchLandings(t)
	why := ""
	if !m.within(t, "the guard of "+link, func() bool {
		pin, ok, served, w := pinKernelServedReason(os.Getpid(), link)
		if ok && !served {
			_ = unix.Close(pin)
		}
		why = w
		return ok && served
	}) {
		t.Fatalf("%s, a descriptor of a FUSE mount's root, came out kernel-served", link)
	}
	if why != reasonUserspaceFS {
		t.Fatalf("%s, decided on a FUSE mount by its fdinfo, recorded %q, want %q", link, why, reasonUserspaceFS)
	}
	if got := landed(); len(got) != 0 {
		t.Fatalf("the guard opened %q before it knew the descriptor was on a FUSE mount", got)
	}
}

// watchLandings records every landing (landingHook) until the test ends.
func watchLandings(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var got []string
	landingHook = func(what string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, what)
	}
	t.Cleanup(func() { landingHook = nil })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// The walk crosses into a kernel-served mount (procfs at /proc) by asking
// the mount table, after RESOLVE_NO_XDEV stopped it at the mount point.
func TestTheWalkCrossesIntoAKernelMount(t *testing.T) {
	pid := os.Getpid()
	if _, w := resolveForTracee(pid, fmt.Sprintf("/proc/%d/root", pid), "/proc/sys"); w != walkResolved {
		t.Fatalf("the walk of /proc/sys = %v, want resolved", w)
	}
}

func TestMountsAtListsTheStackUnderTheParent(t *testing.T) {
	tab := parseMountinfo([]byte(strings.Join([]string{
		"20 1 0:1 / / rw - ext4 /dev/sda1 rw",
		"30 20 0:2 / /proc rw - proc proc rw",
		"40 20 0:3 / /home/a/mnt rw - fuse.sshfs host: rw",
		"41 20 0:4 / /home/b/mnt rw - tmpfs tmpfs rw",
		"50 20 0:5 / /data rw - tmpfs tmpfs rw",
		"51 50 0:6 / /data rw - fuse.s3fs s3 rw", // stacked on 50
		`60 20 0:7 / /with\040space rw - fuse.x x rw`,
		"70 30 0:8 / /proc/mnt rw - tmpfs tmpfs rw",
	}, "\n")))
	for _, tc := range []struct {
		parent int
		name   string
		want   []int
	}{
		{20, "proc", []int{30}},
		{20, "mnt", []int{40, 41}}, // two directories of 20 hold an mnt; mountAt tells them apart
		{20, "data", []int{50, 51}},
		{20, "with space", []int{60}},
		{30, "mnt", []int{70}},
		{20, "nothing", nil},
		{99, "proc", nil},
	} {
		got := tab.mountsAt(tc.parent, tc.name)
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("mountsAt(%d, %q) = %v; want %v", tc.parent, tc.name, got, tc.want)
		}
	}
	if !tab.ids[40] || tab.ids[41] || tab.at[41].point != "/home/b/mnt" {
		t.Fatalf("table: %v %v", tab.ids, tab.at)
	}
}

// A FUSE mount named like a kernel mount under the same parent mount (here
// <tmp>/proc beside /proc, both on the root mount) does not make the kernel
// one unnameable: the walk tells them apart by the whole mount point, and
// lands on neither the FUSE one nor anything below it.
func TestAFUSEMountDoesNotShadowAKernelMountOfTheSameName(t *testing.T) {
	parent := fuseFixture(t)
	rootID, okR := mountIDOfPath("/")
	tmpID, okT := mountIDOfPath(parent)
	procParent, okP := parentMountOf("/proc")
	if !okR || !okT || !okP || tmpID != rootID || procParent != rootID {
		t.Skipf("needs the temp dir and /proc both on the root mount (root %d, temp %d, /proc's parent %d)", rootID, tmpID, procParent)
	}
	mnt := filepath.Join(parent, "proc")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuse(t, mnt)
	pid := os.Getpid()
	if !m.lands(t, pid, filepath.Join(mnt, "sys")) {
		t.Fatalf("%s/sys: the walk went past a FUSE mount", mnt)
	}
	// Not m.lands: the walk lands on /proc, rightly, and m.lands refuses
	// any landing named like the FUSE mount.
	if !m.within(t, "the walk of /proc/sys", func() bool {
		_, w := resolveForTracee(pid, fmt.Sprintf("/proc/%d/root", pid), "/proc/sys")
		return w == walkResolved
	}) {
		t.Fatalf("/proc/sys did not resolve beside a FUSE mount named proc")
	}
}

// mountIDOfPath is the mount id of path's own directory, from an O_PATH
// open of it (the path must not be on a mount nobody serves).
func mountIDOfPath(path string) (int, bool) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, false
	}
	defer func() { _ = unix.Close(fd) }()
	return mountIDOf(os.Getpid(), fd)
}

// parentMountOf is the parent mount id of the mount at point.
func parentMountOf(point string) (int, bool) {
	tab, ok := mountsOf(os.Getpid(), true)
	if !ok {
		return 0, false
	}
	for _, p := range tab.at {
		if p.point == point {
			return p.parent, true
		}
	}
	return 0, false
}

func TestPointInViewIsRelativeToTheTraceeRoot(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := pointInView(os.Getpid(), fd, "mnt"); !ok || got != filepath.Join(real, "mnt") {
		t.Fatalf("pointInView = %q, %v; want %q", got, ok, filepath.Join(real, "mnt"))
	}
}

func TestFdinfoPathOfNamesOnlyDescriptorLinks(t *testing.T) {
	for link, want := range map[string]string{
		"/proc/12/fd/3":     "/proc/12/fdinfo/3",
		"/proc/self/fd/7":   "/proc/self/fdinfo/7",
		"/proc/12/exe":      "",
		"/proc/12/root":     "",
		"/proc/12/fd/x":     "",
		"/proc/12/fd/3/sub": "",
		"/tmp/fd/3":         "",
	} {
		got, ok := fdinfoPathOf(link)
		if got != want || ok != (want != "") {
			t.Errorf("fdinfoPathOf(%q) = %q, %v; want %q", link, got, ok, want)
		}
	}
}

// A lookup lands on the top of a mount stack. A kernel-served mount over a
// FUSE one (a checkout bind-mounted over a FUSE workspace) is kernel-served
// to the walk; a FUSE mount over a kernel one is served. Same-named mounts in
// other directories of the parent are told apart by the whole mount point.
func TestClassifyAnswersForTheTopOfTheStackAtThePoint(t *testing.T) {
	tab := parseMountinfo([]byte(strings.Join([]string{
		"20 1 0:1 / / rw - ext4 /dev/sda1 rw",
		"40 20 0:3 / /home/a/mnt rw - fuse.sshfs host: rw",
		"41 20 0:4 / /home/b/mnt rw - tmpfs tmpfs rw",
		"50 20 0:5 / /ws rw - fuse.s3fs s3 rw",
		"51 50 8:1 /src /ws rw - ext4 /dev/sda1 rw", // bind over the FUSE workspace
		"60 20 0:6 / /up rw - tmpfs tmpfs rw",
		"61 60 0:7 / /up rw - fuse.x x rw", // FUSE over tmpfs
	}, "\n")))
	for _, tc := range []struct {
		name, point   string
		pointOK       bool
		served, known bool
	}{
		{"ws", "/ws", true, false, true},
		{"ws", "", false, false, true},
		{"up", "/up", true, true, true},
		{"mnt", "/home/b/mnt", true, false, true},
		{"mnt", "/home/a/mnt", true, true, true},
		{"mnt", "", false, true, true}, // cannot tell them apart: served
		{"mnt", "/home/c/mnt", true, false, false},
		{"none", "/none", true, false, false},
	} {
		served, known := tab.classify(20, tc.name, tc.point, tc.pointOK)
		if served != tc.served || known != tc.known {
			t.Errorf("classify(%q, %q, %v) = %v, %v; want %v, %v", tc.name, tc.point, tc.pointOK, served, known, tc.served, tc.known)
		}
	}
}

// The image of a process exec'd from a FUSE mount is decided from its
// mapping's device before /proc/<pid>/exe is opened (#24684): the open
// lands on the image, and with syscall auditing on the landing asks the
// server for its security.capability. An image on a kernel filesystem is
// still pinned.
func TestTheExeLinkOfAFUSEImageAsksNothing(t *testing.T) {
	self := testBinary(t)
	image, err := os.ReadFile(self) //nolint:gosec // G304: this test binary
	if err != nil {
		t.Fatal(err)
	}
	parent := fuseFixture(t)
	backing := filepath.Join(parent, "backing")
	if err := os.WriteFile(backing, image, 0o700); err != nil { //nolint:gosec // G306: exec'd below
		t.Fatal(err)
	}
	mnt := filepath.Join(parent, "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuseServing(t, mnt, backing)
	onFUSE := startSleeper(t, filepath.Join(mnt, "f"))
	link := fmt.Sprintf("/proc/%d/exe", onFUSE)
	landed := watchLandings(t)
	if !m.within(t, "the guard of "+link, func() bool {
		pin, ok, served := pinKernelServed(onFUSE, link)
		if ok && !served {
			_ = unix.Close(pin)
		}
		return served
	}) {
		t.Fatalf("%s, an image on a FUSE mount, came out kernel-served", link)
	}
	if got := landed(); len(got) != 0 {
		t.Fatalf("the guard landed on %q before it knew the image was on a FUSE mount", got)
	}
	kernel := startSleeper(t, self)
	pin, ok, served := pinKernelServed(kernel, fmt.Sprintf("/proc/%d/exe", kernel))
	if !ok || served {
		t.Fatalf("this test binary: ok %v served %v, want pinned and kernel-served", ok, served)
	}
	_ = unix.Close(pin)
}

// sleeperEnv makes this test binary sleep instead of testing: a sleeper
// that runs under any name, which a multicall sleep (BusyBox, Ubuntu
// 26.04's rust coreutils) does not when it is copied to "f".
const sleeperEnv = "CILOCK_TEST_SLEEPER"

// runSleeperIfAsked is TestMain's: in a sleeper it sleeps a minute and exits.
func runSleeperIfAsked() {
	if os.Getenv(sleeperEnv) == "1" {
		time.Sleep(time.Minute)
		os.Exit(0)
	}
}

// testBinary is this test binary, the image startSleeper runs.
func testBinary(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		t.Fatal(err)
	}
	return self
}

// startSleeper runs path (a copy of this test binary) as a sleeper, killed
// at cleanup, and returns its pid once /proc/<pid>/exe names path. A shell
// execs it, so the image is read by the child alone: Go forks with vfork,
// and a parent held in vfork while its own listener must serve the exec
// would stop the world on it.
func startSleeper(t *testing.T, path string) int {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("no sh: %v", err)
	}
	env := append(os.Environ(), sleeperEnv+"=1")
	pid, err := syscall.ForkExec(sh, []string{"sh", "-c", `exec "$0"`, path}, &syscall.ProcAttr{Env: env})
	if err != nil {
		t.Fatalf("exec %s: %v", path, err)
	}
	t.Cleanup(func() {
		_ = unix.Kill(pid, unix.SIGKILL)
		_, _ = unix.Wait4(pid, nil, 0, nil)
	})
	for deadline := time.Now().Add(fuseDeadline); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if got, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil && got == path {
			return pid
		}
	}
	t.Fatalf("%d never ran %s", pid, path)
	return 0
}

// An image is decided by its mappings' devices: this test binary, run from
// a kernel filesystem, is kernel-served, a name no mapping carries is undecided, and a FUSE root's
// device is userspace while a bind mount's under it is not (rootless
// podman's /workspace). Same-named mappings on two devices are each
// decided.
func TestImageDevServedDecidesByTheMappingsDevice(t *testing.T) {
	self := testBinary(t)
	pid := startSleeper(t, self)
	if served, decided := imageDevServed(pid, self); !decided || served {
		t.Fatalf("this test binary: served %v decided %v, want decided kernel-served", served, decided)
	}
	if _, decided := imageDevServed(pid, "/no/such/image"); decided {
		t.Fatal("a name no mapping carries was decided")
	}
	tab := parseMountinfo([]byte(strings.Join([]string{
		"30 1 0:90 / / rw - fuse.fuse-overlayfs fuse-overlayfs rw",
		"31 30 259:2 /home/u/src /workspace rw - ext4 /dev/nvme0n1p2 rw",
	}, "\n")))
	if user, known := tab.devs["259:2"]; !known || user {
		t.Errorf("the bind mount's device: userspace %v known %v, want kernel-served", user, known)
	}
	if user, known := tab.devs["0:90"]; !known || !user {
		t.Errorf("the FUSE root's device: userspace %v known %v, want userspace", user, known)
	}
	maps := []byte(strings.Join([]string{
		"55d0-55d1 r--p 00000000 103:02 1234                      /work/cc",
		"55d1-55d2 r-xp 00001000 103:02 1234                      /work/cc",
		"7f00-7f01 r-xp 00000000 00:5a 99                         /work/cc",
		"7f10-7f11 r-xp 00000000 103:02 77                        /work/cc2",
		"7f20-7f21 r-xp 00000000 103:02 78                        /work/a\\012b",
	}, "\n"))
	if got := mappedDevs(maps, "/work/cc"); !slices.Equal(got, []string{"259:2", "0:90"}) {
		t.Errorf("mappedDevs(/work/cc) = %q, want both devices", got)
	}
	if got := mappedDevs(maps, "/work/a\nb"); !slices.Equal(got, []string{"259:2"}) {
		t.Errorf("mappedDevs of a name with a newline = %q", got)
	}
}

// One file opened while its mount could not be decided and again once it
// was decided FUSE keeps both observations: an undecided record does not
// hide the FUSE one (#24816). The same reason twice is recorded once.
func TestAUserspaceOpenIsRecordedOncePerReason(t *testing.T) {
	p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
	const path = "/w/f"
	gone := "/proc/self/fd/-1" // no such link: the name is the open's own
	for _, why := range []string{reasonUndecidedFS, reasonUserspaceFS, reasonUserspaceFS, reasonUndecidedFS} {
		p.recordUserspaceOpen(7, pendingOpen{path: path}, gone, why)
	}
	got := map[string]int{}
	for _, u := range p.getProcInfo(7).UnhashedOpens {
		if u.Path != path {
			t.Fatalf("unhashed open of %q, want %q", u.Path, path)
		}
		got[u.Reason]++
	}
	if len(got) != 2 || got[reasonUndecidedFS] != 1 || got[reasonUserspaceFS] != 1 {
		t.Fatalf("unhashed opens by reason %v, want each of the two reasons once", got)
	}
}
