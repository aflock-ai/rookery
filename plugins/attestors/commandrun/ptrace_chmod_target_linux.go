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
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// chmodTarget names the object a chmod, fchmod, fchmodat or fchmodat2 of
// path acts on for the tracee pid, stopped at the syscall's entry (#13608).
// The kernel follows every link in a chmod's path, the last one too unless
// follow is false (AT_SYMLINK_NOFOLLOW), so the name the build gave can be a
// link whose target is what changes.
//
// Each step of the walk is the kernel's own (walkNoProcfs; #13474 modelled
// whole walks in user space for nine review rounds), from the tracee's cwd or
// dirfd, or its root for an absolute path, with the tracee's root as the
// walking thread's root. A mount is found by the mount it sits on, not by the
// caller's namespace, so the walk stays on the tracee's mounts. The tracee's
// root must be cilock's root directory, or the name read back would be in
// another tree; it may sit on another mount (its own mount namespace, as the
// fanotify gate runs the build), and then the walk runs on a thread that
// unshares CLONE_FS and chroots there, which takes CAP_SYS_CHROOT.
//
// The name is the object's own, read back in the tracee's root and kept only
// if it still reaches that object on that mount (a pipe or a deleted file has
// none); else ok is false, path is returned, and atPathResolved counts it.
func chmodTarget(pid int, dirfd int32, path string, emptyPath, follow bool) (string, bool) {
	if path == "" && !emptyPath {
		return path, false
	}
	// The base and the root are pinned once the mount table calls them
	// kernel-served, and every step after them is decided before it lands
	// (stepCheck): a lookup on a mount a tracee serves waits for that tracee,
	// and the tracee waits for this thread (#15610, #24814).
	base := -1 // the kernel ignores dirfd for an absolute path
	if !filepath.IsAbs(path) {
		pin, ok, served := pinKernelServed(pid, traceeBase(pid, dirfd))
		if !ok || served {
			return path, false
		}
		base = pin
		defer func() { _ = unix.Close(base) }()
	}
	root, ok, served := pinKernelServed(pid, fmt.Sprintf("/proc/%d/root", pid))
	if !ok || served {
		return path, false
	}
	defer func() { _ = unix.Close(root) }()
	// Before any chroot: the chrooted root need not hold a procfs.
	fds, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return path, false
	}
	defer func() { _ = unix.Close(fds) }()
	theirs, ok := statxMount(root, "", unix.AT_EMPTY_PATH)
	ours, ok2 := statMount("/")
	if !ok || !ok2 || theirs.dev != ours.dev || theirs.ino != ours.ino {
		return path, false // chroot or pivot_root: "/tmp/x" there is <root>/tmp/x here
	}
	var name string
	if theirs == ours {
		name, ok = kernelWalkName(stepCheck{pid: pid}, root, base, fds, path, follow)
	} else {
		// The mount decisions read procfs by path, which the chrooted
		// thread may not have: it hands them back to this one.
		asks := make(chan func())
		chk := stepCheck{pid: pid, host: func(f func()) {
			ran := make(chan struct{})
			asks <- func() { defer close(ran); f() }
			<-ran
		}}
		name, ok = inRootAnswering(root, func() (string, bool) { return kernelWalkName(chk, root, base, fds, path, follow) }, asks)
	}
	if !ok {
		return path, false
	}
	return name, true
}

// stepCheck decides, for tracee pid, each mount a chmod walk would land on,
// from pid's mount table, before it lands there. Its answers read procfs by
// absolute path, so a walk on a thread chrooted to the tracee's root runs
// them through host, on a thread that is not chrooted; host is nil on an
// ordinary thread.
type stepCheck struct {
	pid  int
	host func(func())
}

func (c stepCheck) run(f func()) {
	if c.host == nil {
		f()
		return
	}
	c.host(f)
}

// crossingServed reports whether the lookup of name in dir, which
// RESOLVE_NO_XDEV stopped at a mount, would land on a userspace-served mount
// or one that cannot be told. ".." leaves dir's mount for one of its
// ancestors, so every ancestor must be kernel-served.
func (c stepCheck) crossingServed(dir int, name string) (served bool) {
	c.run(func() {
		if name == ".." {
			served = ancestorServed(c.pid, dir)
			return
		}
		s, known := mountAt(c.pid, dir, name, true)
		served = s || !known
	})
	return served
}

// fdServed is fdServed for c's tracee, run where procfs can be read.
func (c stepCheck) fdServed(fd int) (served bool) {
	c.run(func() { served = fdServed(c.pid, fd) })
	return served
}

// ancestorServed reports whether any mount above the one dir is on, in pid's
// table, is userspace-served or unknown: ".." from the root of dir's mount
// lands in one of them.
func ancestorServed(pid, dir int) bool {
	id, ok := mountIDOf(os.Getpid(), dir)
	if !ok {
		return true
	}
	t, ok := mountsOf(pid, false)
	if !ok {
		return true
	}
	for range len(t.at) {
		place, known := t.at[id]
		if !known {
			return true
		}
		user, listed := t.ids[place.parent]
		if !listed || place.parent == id {
			return false // id is the namespace's root mount: nothing above it
		}
		if user {
			return true
		}
		id = place.parent
	}
	return true
}

// inRootAnswering is inRoot while this goroutine runs every function the
// walk sends on asks, until the walk returns.
func inRootAnswering(root int, f func() (string, bool), asks <-chan func()) (string, bool) {
	type result struct {
		name string
		ok   bool
	}
	done := make(chan result, 1)
	go func() {
		name, ok := inRoot(root, f)
		done <- result{name, ok}
	}()
	for {
		select {
		case ask := <-asks:
			ask()
		case r := <-done:
			return r.name, r.ok
		}
	}
}

// kernelWalkName opens path as walkNoProcfs does, or takes base itself for an
// empty path (fchmod, AT_EMPTY_PATH), and returns the object's name in the
// calling thread's root. fds is a descriptor of /proc/self/fd. The name read
// back is walked again the same checked way, from root, to show it still
// reaches that object on that mount.
func kernelWalkName(chk stepCheck, root, base, fds int, path string, follow bool) (string, bool) {
	fd := base
	if path != "" {
		links := 0
		var err error
		if fd, err = walkNoProcfs(chk, root, base, path, follow, &links); err != nil {
			return "", false
		}
		defer func() { _ = unix.Close(fd) }()
	} else if onProcfs(fd) {
		return "", false
	}
	obj, ok := statxMount(fd, "", unix.AT_EMPTY_PATH)
	buf := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(fds, strconv.Itoa(fd), buf)
	if !ok || err != nil || n >= len(buf) || !filepath.IsAbs(string(buf[:n])) {
		return "", false
	}
	name := string(buf[:n])
	links := 0
	again, err := walkNoProcfs(chk, root, root, name, false, &links)
	if err != nil {
		return "", false
	}
	named, ok := statxMount(again, "", unix.AT_EMPTY_PATH)
	_ = unix.Close(again)
	if !ok || named != obj {
		return "", false
	}
	return name, true
}

var (
	errProcfs    = errors.New("chmod target: the walk reached procfs")
	errUserspace = errors.New("chmod target: the walk reached a userspace-served mount, or one it could not decide")
)

// walkNoProcfs opens path from dir, or from root when it is absolute, one name
// at a time: each step is openat2 of a single name with RESOLVE_NO_SYMLINKS,
// so the kernel crosses the mounts and applies the thread's root to "..". A
// link is read and its target walked from the directory holding it, the last
// one only when follow or a trailing slash says so, and links counts them
// against the kernel's limit.
//
// A step onto procfs ends the walk: /proc/self is a plain link whose target
// is the reader, so what follows it is the tracer's, even off procfs, as a
// directory mounted over each reader's /proc/<pid>/fdinfo shows (review round
// 1 on #14120). One openat2 of the whole path follows it without a trace.
// A step onto a userspace-served mount ends it too, before it lands
// (openStep).
func walkNoProcfs(chk stepCheck, root, dir int, path string, follow bool, links *int) (int, error) {
	if strings.HasPrefix(path, "/") {
		dir = root
	}
	cur, _, err := openStep(chk, dir, ".")
	if err != nil {
		return -1, err
	}
	names := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	trailing := strings.HasSuffix(path, "/")
	for i, name := range names {
		next, mode, err := openStep(chk, cur, name)
		if err == nil && mode == unix.S_IFLNK && (i < len(names)-1 || follow || trailing) {
			next, err = followLink(chk, root, cur, next, links)
		}
		_ = unix.Close(cur)
		if err != nil {
			return -1, err
		}
		cur = next
	}
	if trailing {
		if mode, err := fdMode(cur); err != nil || mode != unix.S_IFDIR {
			_ = unix.Close(cur)
			return -1, unix.ENOTDIR
		}
	}
	return cur, nil
}

// followLink reads link, closes it, and walks its target from dir.
func followLink(chk stepCheck, root, dir, link int, links *int) (int, error) {
	buf := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(link, "", buf)
	_ = unix.Close(link)
	*links++
	switch {
	case err != nil:
		return -1, err
	case n == 0 || n >= len(buf):
		return -1, unix.ENOENT
	case *links > maxTraceeLinks:
		return -1, unix.ELOOP
	}
	return walkNoProcfs(chk, root, dir, string(buf[:n]), true, links)
}

// openStep opens one name in dir, a link as itself, refuses procfs, and
// returns the file type. dir was decided kernel-served, so the lookup asks
// no server; a mount at name is decided from the tracee's table before the
// step lands on it (with syscall auditing on, landing asks the mounted
// filesystem for the inode's security.capability, #24676), and the object
// reached is decided before it is stat'ed. A userspace-served mount, or one
// that cannot be told, ends the walk (#24814).
func openStep(chk stepCheck, dir int, name string) (int, uint32, error) {
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	}
	fd, err := unix.Openat2(dir, name, how)
	if errors.Is(err, unix.EXDEV) {
		// The crossing is decided from the table, then taken by name: a
		// mount made at name in between is landed on, the one-syscall
		// window traceeWalk.step and mountsOf name. What it reached is
		// still decided below before anything stats it.
		if chk.crossingServed(dir, name) {
			return -1, 0, errUserspace
		}
		landing(name)
		how.Resolve &^= unix.RESOLVE_NO_XDEV
		if fd, err = unix.Openat2(dir, name, how); err == nil && chk.fdServed(fd) {
			_ = unix.Close(fd)
			return -1, 0, errUserspace
		}
	}
	// Without a crossing fd is on dir's mount, decided already.
	if err != nil {
		return -1, 0, err
	}
	mode, err := fdMode(fd)
	if err == nil && onProcfs(fd) {
		err = errProcfs
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, 0, err
	}
	return fd, mode, nil
}

// onProcfs reports whether fd is on procfs, or cannot be told.
func onProcfs(fd int) bool {
	var fs unix.Statfs_t
	return unix.Fstatfs(fd, &fs) != nil || fs.Type == unix.PROC_SUPER_MAGIC
}

// fstatFD is unix.Fstat; a test replaces it to make a file type unreadable.
var fstatFD = unix.Fstat

// fdMode is fd's file type; unreadable is an error, never "not a link".
func fdMode(fd int) (uint32, error) {
	var st unix.Stat_t
	if err := fstatFD(fd, &st); err != nil {
		return 0, err
	}
	return st.Mode & unix.S_IFMT, nil
}

// inRoot runs f on a thread that unshares its filesystem context and chroots
// to root. The thread is never handed back: it exits with its goroutine.
func inRoot(root int, f func() (string, bool)) (name string, ok bool) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked, except on the leader
		name, ok = inRootLocked(root, f, false)
	}()
	<-done
	return name, ok
}

// inRootLocked is inRoot on the thread the calling goroutine is locked to.
// That is never the thread-group leader: its root and cwd are cilock's own
// (/proc/<pid>/root and cwd, what every later path cilock resolves or writes
// is read against), and Go does not end the leader when a goroutine exits
// locked to it, so a change there would last the whole run. On the leader the
// goroutine keeps it held, so the scheduler cannot offer it again, and hands
// the work to one new thread once; if that were the leader too, nothing runs
// and the name is unplaced.
func inRootLocked(root int, f func() (string, bool), handedOff bool) (name string, ok bool) {
	if unix.Gettid() == unix.Getpid() {
		defer runtime.UnlockOSThread()
		if handedOff {
			return "", false
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			runtime.LockOSThread() // never unlocked: not the leader, which is held
			name, ok = inRootLocked(root, f, true)
		}()
		<-done
		return name, ok
	}
	if unix.Unshare(unix.CLONE_FS) != nil || unix.Fchdir(root) != nil || unix.Chroot(".") != nil {
		return "", false
	}
	return f()
}

// chmodResolver is chmodTarget as an atResolver. A name the walk moved off
// the lexical join is counted in pathsResolvedAtEntry, as a rename's is: it
// is the filesystem as the entry stop saw it.
//
// path is in the recorded form readSyscallReg returns, and so is the name
// returned. chmodTarget walks the tracee's raw bytes, one name at a time, and
// names the object by a raw readlink; walked as recorded, a name with an
// escape in it named no file, and a placed one reached the attestation raw.
func (p *ptraceContext) chmodResolver(follow bool) atResolver {
	return func(pid int, dirfd int32, path string, emptyPath bool) (string, bool) {
		raw := osPath(path)
		name, ok := chmodTarget(pid, dirfd, raw, emptyPath, follow)
		if ok {
			if lex, lok := lexicalAtPathRaw(pid, dirfd, raw, emptyPath); !lok || filepath.Clean(lex) != name {
				p.pathsResolvedAtEntry++
			}
		}
		return recordedPath(name), ok
	}
}
