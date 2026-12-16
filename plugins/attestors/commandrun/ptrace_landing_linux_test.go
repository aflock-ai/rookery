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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// decidesBound bounds a check that must decide without the mount answering
// the calling thread: far over a landing's deadline, far under fuseDeadline.
const decidesBound = 10 * time.Second

// decides runs check, which must return without the mount answering the
// thread that runs it. The mount answers nothing this process asks, so a
// check that waited on it would never return; requests a landing sends from
// another thread (landOffThread) are allowed, and are what the stop thread
// no longer waits for (#24828).
func (m *testMount) decides(t *testing.T, what string, check func() bool) bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() { done <- check() }()
	select {
	case ok := <-done:
		return ok
	case <-time.After(decidesBound):
		m.release()
		<-done
		t.Fatalf("%s waited %s on a FUSE mount nobody serves", what, decidesBound)
		return false
	}
}

// fsThreadOn starts a thread of this process with its own fs_struct
// (unshare CLONE_FS) whose cwd, and with chroot its root too, is the root of
// the mount fd (a test's landing on it) is on, and returns its thread id.
// The thread is never handed back to the Go scheduler: it exits with its
// goroutine at cleanup.
func (m *testMount) fsThreadOn(t *testing.T, fd int, chroot bool) int {
	t.Helper()
	tids, errs, done := make(chan int, 1), make(chan error, 1), make(chan struct{})
	t.Cleanup(func() { close(done) })
	m.setup.Store(true)
	defer m.setup.Store(false)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with this goroutine
		err := unix.Unshare(unix.CLONE_FS)
		if err == nil {
			err = unix.Fchdir(fd)
		}
		if err == nil && chroot {
			err = unix.Chroot(".")
		}
		if err != nil {
			errs <- err
			return
		}
		tids <- unix.Gettid()
		<-done
	}()
	select {
	case tid := <-tids:
		return tid
	case err := <-errs:
		if chroot && errors.Is(err, unix.EPERM) {
			t.Skip("chroot refused: no CAP_SYS_CHROOT (the kernel matrix runs this as root)")
		}
		t.Fatalf("a thread on %s: %v", m.dir, err)
	case req := <-m.asked:
		m.release()
		t.Fatalf("the thread's chdir into %s asked %s, which the test does not answer", m.dir, req)
	case <-time.After(fuseDeadline):
		m.release()
		t.Fatalf("the thread's chdir into %s did not return", m.dir)
	}
	return 0
}

// fuseRootThread mounts a testMount and starts a thread on its root
// (fsThreadOn), returning the mount and the thread id.
func fuseRootThread(t *testing.T, chroot bool) (*testMount, int) {
	t.Helper()
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuse(t, mnt)
	fd := m.landOn(t)
	t.Cleanup(func() { _ = unix.Close(fd) })
	return m, m.fsThreadOn(t, fd, chroot)
}

// A task whose cwd is on a FUSE mount: the cwd base of a relative name is
// decided without the stop thread landing on it. With syscall auditing on,
// the landing asks the server for the cwd's security.capability, and the
// server may be a tracee stopped for this very thread (#24828).
func TestTheCwdOfATaskOnAFUSEMountIsNotLandedOnByTheStopThread(t *testing.T) {
	m, tid := fuseRootThread(t, false)
	link := fmt.Sprintf("/proc/%d/cwd", tid)
	landed := watchLandings(t)
	if m.decides(t, "the cwd base "+link, func() bool {
		_, ok := readMagicLink(tid, "", link)
		return ok
	}) {
		t.Fatalf("%s, a FUSE mount's root, was read as a name to resolve against", link)
	}
	if slices.Contains(landed(), link) {
		t.Fatalf("the stop thread landed on %s before deciding it", link)
	}
	if _, served := programServed(tid, "prog"); !served {
		t.Fatalf("a relative exec name under a cwd on a FUSE mount came out kernel-served")
	}
	if slices.Contains(landed(), link) {
		t.Fatalf("the stop thread landed on %s for a relative exec name", link)
	}
}

// A name a build passes through its own cwd link (/proc/<tid>/cwd/f) is
// walked into the link without the stop thread landing on the cwd.
func TestAWalkThroughACwdLinkOnAFUSEMountDoesNotLandOnIt(t *testing.T) {
	m, tid := fuseRootThread(t, false)
	path := fmt.Sprintf("/proc/%d/cwd/f", tid)
	landed := watchLandings(t)
	if !m.decides(t, "the walk of "+path, func() bool {
		_, w := resolveForTracee(os.Getpid(), "", path)
		return w == walkUnnameable
	}) {
		t.Fatalf("the walk of %s, through a cwd on a FUSE mount, was not unnameable", path)
	}
	if slices.Contains(landed(), "cwd") {
		t.Fatalf("the stop thread landed on the cwd link of %s before deciding it", path)
	}
}

// A task whose root is a FUSE mount's: its view is decided without the stop
// thread landing on the root.
func TestTheRootOfATaskOnAFUSEMountIsNotLandedOnByTheStopThread(t *testing.T) {
	m, tid := fuseRootThread(t, true)
	link := fmt.Sprintf("/proc/%d/root", tid)
	landed := watchLandings(t)
	if m.decides(t, "the view of "+link, func() bool {
		_, ok := traceeView(tid)
		return ok
	}) {
		t.Fatalf("%s, a FUSE mount's root, gave a view to walk", link)
	}
	if slices.Contains(landed(), link) {
		t.Fatalf("the stop thread landed on %s before deciding it", link)
	}
}

// withLandingDeadlines sets landingDeadline and landingRetryDeadline for one
// test.
func withLandingDeadlines(t *testing.T, first, retry time.Duration) {
	t.Helper()
	oldFirst, oldRetry := landingDeadline.Swap(int64(first)), landingRetryDeadline.Swap(int64(retry))
	t.Cleanup(func() {
		landingDeadline.Store(oldFirst)
		landingRetryDeadline.Store(oldRetry)
	})
}

// withMaxStalledLandings sets maxStalledLandings for one test.
func withMaxStalledLandings(t *testing.T, n int64) {
	t.Helper()
	old := maxStalledLandings.Swap(n)
	t.Cleanup(func() { maxStalledLandings.Store(old) })
}

// A landing its server does not answer ends at the deadline, stalled, and
// its key is remembered. Nothing keyed by text answers a landing: however
// many landings of one tracee, link and text are stalled, a kernel object
// under the same key (a cwd moved back, by fchdir, to the kernel directory
// a FUSE mount now covers, which reads the same text: review rounds 3 to
// 7) is still landed on and returned. Once the server goes away, every
// late landing finishes and the key is forgotten.
func TestALandingItsServerDoesNotAnswerEndsAtTheDeadline(t *testing.T) {
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuse(t, mnt)
	root := m.landOn(t)
	defer func() { _ = unix.Close(root) }()
	key := mnt + "/x"
	start := landingsWaiting()
	land := func(dir int, name string) (int, error) {
		fd, err := -1, error(nil)
		m.decides(t, "a landing of "+name+" keyed "+key, func() bool {
			fd, err = landOffThread(os.Getpid(), dir, name, key)
			return true
		})
		return fd, err
	}
	withLandingDeadlines(t, 100*time.Millisecond, 50*time.Millisecond)
	if fd, err := land(root, "x"); !errors.Is(err, errLandingStalled) { // LOOKUP x, never answered
		_ = unix.Close(fd)
		t.Fatalf("a landing the server never answers: %v, want stalled", err)
	}
	select {
	case req := <-m.asked:
		if req != "LOOKUP" {
			t.Fatalf("the landing asked %s, want LOOKUP", req)
		}
	case <-time.After(decidesBound):
		t.Fatalf("the stalled landing asked the mount nothing: it did not land")
	}
	const stalls = 8
	for i := 1; i < stalls; i++ {
		if fd, err := land(root, "x"); !errors.Is(err, errLandingStalled) {
			_ = unix.Close(fd)
			t.Fatalf("landing %d of a stalled key: %v, want stalled", i+1, err)
		}
	}
	if !landingStalled(key) || landingsWaiting() != start+stalls {
		t.Fatalf("after %d stalls: remembered %v, %d waiting; want remembered, %d", stalls, landingStalled(key), landingsWaiting(), start+stalls)
	}
	// A generous retry wait: what is checked is that nothing answers in
	// the landing's place, not how fast a kernel landing is on a loaded host.
	withLandingDeadlines(t, 100*time.Millisecond, decidesBound/2)
	fd, err := land(unix.AT_FDCWD, "/proc/self/status")
	if err != nil {
		t.Fatalf("a kernel object under a key with %d landings stalled: %v, want it landed on", stalls, err)
	}
	_ = unix.Close(fd)
	m.release() // every stalled landing fails, and the key is forgotten
	for deadline := time.Now().Add(decidesBound); landingStalled(key) || landingsWaiting() != start; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("after the server went away: remembered %v, %d waiting; want forgotten, %d", landingStalled(key), landingsWaiting(), start)
		}
	}
}

// With maxStalledLandings waiting, a landing is answered stalled without
// being started (a resource limit, as EMFILE is); once they finish, a
// landing is started again.
func TestALandingPastTheThreadBoundIsNotStarted(t *testing.T) {
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuse(t, mnt)
	root := m.landOn(t)
	defer func() { _ = unix.Close(root) }()
	start := landingsWaiting()
	withMaxStalledLandings(t, int64(start+2))
	withLandingDeadlines(t, 50*time.Millisecond, 50*time.Millisecond)
	land := func(dir int, name string) (int, error) {
		fd, err := -1, error(nil)
		m.decides(t, "a landing of "+name, func() bool {
			fd, err = landOffThread(os.Getpid(), dir, name, "")
			return true
		})
		return fd, err
	}
	for i := 0; i < 2; i++ {
		if fd, err := land(root, "x"); !errors.Is(err, errLandingStalled) { // LOOKUP x, never answered
			_ = unix.Close(fd)
			t.Fatalf("landing %d the server never answers: %v, want stalled", i+1, err)
		}
	}
	if fd, err := land(unix.AT_FDCWD, "/proc/self/status"); !errors.Is(err, errLandingStalled) {
		_ = unix.Close(fd)
		t.Fatalf("a landing with the thread bound reached: %v, want stalled", err)
	}
	if got := landingsWaiting(); got != start+2 {
		t.Fatalf("a landing past the thread bound was started: %d waiting, want %d", got, start+2)
	}
	m.release()
	for deadline := time.Now().Add(decidesBound); landingsWaiting() != start; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d landings still waiting after the server went away, want %d", landingsWaiting(), start)
		}
	}
	fd, err := landOffThread(os.Getpid(), unix.AT_FDCWD, "/proc/self/status", "")
	if err != nil {
		t.Fatalf("a landing once the bound has room again: %v, want it landed on", err)
	}
	_ = unix.Close(fd)
}

// Concurrent landings reserve their slots before starting: however many
// race for the bound, no more than maxStalledLandings are in flight
// (review round 8).
func TestConcurrentLandingsDoNotOverrunTheThreadBound(t *testing.T) {
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuse(t, mnt)
	root := m.landOn(t)
	defer func() { _ = unix.Close(root) }()
	start := landingsWaiting()
	const bound, racers = 2, 16
	withMaxStalledLandings(t, int64(start+bound))
	withLandingDeadlines(t, 50*time.Millisecond, 50*time.Millisecond)
	var wg sync.WaitGroup
	m.decides(t, "racing landings", func() bool {
		for range racers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if fd, err := landOffThread(os.Getpid(), root, "x", ""); err == nil { // LOOKUP x, never answered
					_ = unix.Close(fd)
				}
			}()
		}
		wg.Wait()
		return true
	})
	if got := landingsWaiting(); got != start+bound {
		t.Fatalf("%d racing landings left %d in flight, want the bound, %d", racers, got, start+bound)
	}
	m.release()
	for deadline := time.Now().Add(decidesBound); landingsWaiting() != start; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d landings still waiting after the server went away, want %d", landingsWaiting(), start)
		}
	}
}

// A root that could not be pinned for want of a landing slot or a
// descriptor is unnameable, never a name that does not exist (review round
// 9): neither says anything about the root.
func TestARootThatCannotBePinnedIsUnnameableNotAbsent(t *testing.T) {
	pid := os.Getpid()
	view := fmt.Sprintf("/proc/%d/root", pid)
	if w, res := openTraceeWalk(pid, view); res != walkResolved {
		t.Fatalf("this process's root: %v, want resolved", res)
	} else {
		w.close()
	}
	withMaxStalledLandings(t, int64(landingsWaiting()))
	if _, res := openTraceeWalk(pid, view); res != walkUnnameable {
		t.Fatalf("with the thread bound reached: %v, want unnameable", res)
	}
	withMaxStalledLandings(t, 256)
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	probe, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(probe)
	var held []int
	defer func() {
		for _, fd := range held {
			_ = unix.Close(fd)
		}
		_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &lim)
	}()
	low := lim
	low.Cur = uint64(probe) + 64 //nolint:gosec // G115: a descriptor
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
	if _, res := openTraceeWalk(pid, view); res != walkUnnameable {
		t.Fatalf("with no descriptor free: %v, want unnameable", res)
	}
}

// currentLandingGen is the generation a landing started now would see.
func currentLandingGen() uint64 {
	stalledLandings.Lock()
	defer stalledLandings.Unlock()
	return stalledLandings.gen
}

// landingsWaiting is the count of landings in flight, each holding a thread.
func landingsWaiting() int {
	stalledLandings.Lock()
	defer stalledLandings.Unlock()
	return stalledLandings.waiting
}

// A stalled landing that finishes after a mount table changed settles
// nothing, served or not: the unmount may have freed its text for a kernel
// directory (review round 1). A newer landing's entry for the key is not
// an older one's to settle either. Stall and settle are bookkeeping only and
// hold no slot, so the count of landings in flight ends where it started.
func TestALandingThatFinishesAfterAnInvalidationSettlesNothing(t *testing.T) {
	const key = "invalidated"
	t.Cleanup(forgetStalledLandings)
	start := landingsWaiting()
	gen := currentLandingGen()
	stallLanding(key, gen)
	stallLanding(key, gen)
	first, second := gen, gen
	forgetStalledLandings()
	if landingStalled(key) {
		t.Fatalf("an invalidation kept a waiting key")
	}
	settleLanding(key, first, true)
	if landingStalled(key) {
		t.Fatalf("a landing that finished after an invalidation re-remembered its key")
	}
	newer := currentLandingGen()
	stallLanding(key, newer)
	stallLanding(key, first) // started before the invalidation: not recorded
	settleLanding(key, newer, false)
	if landingStalled(key) {
		t.Fatalf("a landing started before an invalidation was recorded under the newer generation")
	}
	stallLanding(key, newer)
	settleLanding(key, second, false)
	if !landingStalled(key) {
		t.Fatalf("an older landing settled a newer landing's key")
	}
	settleLanding(key, newer, true)
	if !landingStalled(key) {
		t.Fatalf("a landing that finished served in its own generation forgot its key")
	}
	forgetStalledLandings()
	if landingStalled(key) {
		t.Fatalf("an invalidation kept a served key")
	}
	if got := landingsWaiting(); got != start {
		t.Fatalf("%d landings waiting after every stall settled, want %d", got, start)
	}
}

// The key carries the mount namespace of the link's task, for a link
// beside ns/ (cwd) and one a level down (map_files), named absolutely
// (linkKey) or from the walk's held directory (landingKey); with no
// namespace to read it is "" and remembers nothing.
func TestALandingKeyCarriesTheTasksMountNamespace(t *testing.T) {
	ns, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Skipf("no mount namespace link: %v", err)
	}
	self, err := os.Readlink("/proc/self/cwd")
	if err != nil {
		t.Fatal(err)
	}
	// Without openat2 (before Linux 5.6, or a seccomp filter refusing it)
	// nothing can be read without crossing a mount: every key is "".
	cwdWant, want := ns+"\x00cwd\x00"+self, ns+"\x00x\x00t"
	if fd, err := openatNoXDev(unix.AT_FDCWD, "/"); errors.Is(err, errNoOpenat2) {
		cwdWant, want = "", ""
	} else if err == nil {
		_ = unix.Close(fd)
	}
	link := fmt.Sprintf("/proc/%d/cwd", os.Getpid())
	if got := linkKey(link); got != cwdWant {
		t.Errorf("linkKey(%s) = %q, want %q", link, got, cwdWant)
	}
	if got := linkKey("/tmp/cwd"); got != "" {
		t.Errorf("linkKey of a name outside /proc = %q, want \"\"", got)
	}
	dir, err := unix.Open(fmt.Sprintf("/proc/%d/map_files", os.Getpid()), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no map_files: %v", err)
	}
	defer func() { _ = unix.Close(dir) }()
	if got := landingKey(dir, "x", "t"); got != want {
		t.Errorf("under map_files, from the held directory: %q, want %q", got, want)
	}
	sys, err := unix.Open("/proc/sys", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no /proc/sys: %v", err)
	}
	defer func() { _ = unix.Close(sys) }()
	if got := landingKey(sys, "x", "t"); got != "" {
		t.Errorf("with no namespace beside it: %q, want \"\"", got)
	}
}

// The key's reads never cross a mount: a FUSE mount over the entry they
// name (a build can mount over procfs in its own namespace) is refused,
// and asked nothing (review round 2).
func TestALandingKeyNeverCrossesIntoAMount(t *testing.T) {
	parent := fuseFixture(t)
	mnt := filepath.Join(parent, "ns")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuse(t, mnt)
	dir, err := unix.Open(parent, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dir) }()
	if m.within(t, "the key's read of ns/mnt under a FUSE mount", func() bool {
		_, err := procLinkNoXDev(dir, "ns/mnt")
		return err == nil
	}) {
		t.Fatalf("procLinkNoXDev read ns/mnt through a FUSE mount")
	}
	if m.within(t, "the key under a FUSE mount", func() bool { return landingKey(dir, "cwd", "t") != "" }) {
		t.Fatalf("landingKey read a namespace through a FUSE mount")
	}
}

// A landing on a kernel-served object returns the object. The fixture is
// procfs's: a checkout can itself be on FUSE (rootless CI).
func TestALandingOnAKernelObjectReturnsIt(t *testing.T) {
	fd, err := landOffThread(os.Getpid(), unix.AT_FDCWD, "/proc/self/status", "kernel-status")
	if err != nil {
		t.Fatalf("landing on /proc/self/status: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()
	if fdServed(os.Getpid(), fd) {
		t.Fatalf("/proc/self/status came out userspace-served")
	}
}

// A cwd or root left on a lazily unmounted FUSE mount (umount -l): the
// mount has left every mount table while the link still refers to it, and
// its text is no longer under the FUSE mount point. Nothing may clear it by
// its text: it is undecided, answered served without the stop thread
// waiting on it, and recorded as undecided rather than as FUSE (#24816).
func TestACwdOrRootOnALazilyUnmountedFUSEMountIsUndecided(t *testing.T) {
	for _, tc := range []struct {
		link   string
		chroot bool
	}{{"cwd", false}, {"root", true}} {
		t.Run(tc.link, func(t *testing.T) {
			m, tid := fuseRootThread(t, tc.chroot)
			fuseUnmount(m.dir)
			if _, still := fuseConnection(m.dir); still {
				t.Fatalf("%s is still in this process's mount table after a lazy unmount", m.dir)
			}
			link := fmt.Sprintf("/proc/%d/%s", tid, tc.link)
			landed := watchLandings(t)
			why := ""
			if !m.decides(t, "the guard of "+link, func() bool {
				pin, ok, served, w := pinKernelServedReason(tid, link)
				if ok && !served {
					_ = unix.Close(pin)
				}
				why = w
				return ok && served
			}) {
				t.Fatalf("%s, on a lazily unmounted FUSE mount, came out kernel-served", link)
			}
			if why != reasonUndecidedFS {
				t.Fatalf("%s, on a mount no table lists, recorded %q, want %q", link, why, reasonUndecidedFS)
			}
			if m.decides(t, "the read of "+link, func() bool {
				if tc.chroot {
					_, ok := traceeView(tid)
					return ok
				}
				_, ok := readMagicLink(tid, "", link)
				return ok
			}) {
				t.Fatalf("%s, on a lazily unmounted FUSE mount, was believed", link)
			}
			if slices.Contains(landed(), link) {
				t.Fatalf("the stop thread landed on %s as a decided link", link)
			}
		})
	}
}

// A sibling sharing the tracee's descriptor table can dup2 a FUSE file onto
// a number after its fdinfo was read kernel-served and before the landing.
// The landing then reaches the FUSE file, and the re-check of the landed
// object's own mount (a mount id other than the one cleared) answers
// served, without the stop thread waiting on the server (#24816 item 7).
func TestADescriptorSwappedOntoAFUSEFileBeforeItsLandingIsServed(t *testing.T) {
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	num, err := unix.Open(filepath.Dir(mnt), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(num) }()
	m := mountFuse(t, mnt)
	fuseRoot := m.landOn(t)
	defer func() { _ = unix.Close(fuseRoot) }()
	link := fmt.Sprintf("/proc/self/fd/%d", num)
	swapped, swapErr := false, error(nil)
	landingHook = func(what string) {
		if what == link && !swapped {
			swapped, swapErr = true, unix.Dup3(fuseRoot, num, unix.O_CLOEXEC)
		}
	}
	t.Cleanup(func() { landingHook = nil })
	if !m.decides(t, "the guard of "+link, func() bool {
		pin, ok, served := pinKernelServed(os.Getpid(), link)
		if ok && !served {
			_ = unix.Close(pin)
		}
		return ok && served
	}) {
		t.Fatalf("%s, swapped onto a FUSE mount's root before its landing, came out kernel-served", link)
	}
	if !swapped || swapErr != nil {
		t.Fatalf("the swap before the landing did not run (ran %v, %v): the descriptor was not decided kernel-served first", swapped, swapErr)
	}
}
