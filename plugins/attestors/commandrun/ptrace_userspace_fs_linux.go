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
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Files a tracee serves (#15610).
//
// The ptrace tracer serves every stop on one thread. A file on a filesystem
// served from userspace (FUSE: fuse-overlayfs under rootless podman and
// buildah, sshfs, an archive mount) is answered by a process, and that process
// may be one of the build's: its file syscalls stop for this same thread. So
// the stop thread must never open, stat, read or walk such a file. If it does,
// it waits for the server, and the server waits for it. The build never ends.
//
// What the stop thread may still do with such a file is procfs only: read
// /proc/<pid>/fdinfo and /proc/<pid>/mountinfo, open a /proc magic link
// O_PATH, which jumps to the file without asking its filesystem anything, and
// open a name in a kernel-served directory O_PATH, which lands on the mount
// there without asking the mounted filesystem anything.
// Every use of a userspace-served file is recorded as an unhashed open with
// reasonUserspaceFS (the opens-unhashed gap), never silently dropped.

// reasonUserspaceFS is the UnhashedOpen reason for a file on a filesystem
// served from userspace.
const reasonUserspaceFS = "served by a userspace filesystem (FUSE), which a traced process may be serving; not read on the tracer thread"

// isUserspaceFSType reports whether a mountinfo filesystem type is served
// from userspace.
func isUserspaceFSType(t string) bool {
	return t == "fuse" || t == "fuseblk" || strings.HasPrefix(t, "fuse.") || strings.HasPrefix(t, "fuseblk.")
}

// userspaceMounts is one mount namespace's table: every mount id, true for
// the userspace-served ones. Mount ids are system-wide and name a mount, not
// a path, so no rename, chroot or bind can make an entry name the wrong one.
type userspaceMounts struct {
	ids map[int]bool
}

// mountTable is a cached table and the open /proc/<pid>/mountinfo it was read
// from. The open file pins the namespace (so its ns link cannot be reused)
// and is the change signal: poll(2) on it reports POLLPRI|POLLERR once a
// mount or unmount changed the namespace since the last report
// (fs/proc_namespace.c mounts_poll). A procfs read; no filesystem is asked.
//
// It is a raw descriptor, never an *os.File: os.Open registers a pollable
// file with the Go runtime's epoll, and mounts_poll hands the change report
// to whichever poller asks first, so the runtime's epoll_wait would take it
// and this poll would never see a mount.
//
// dev and ino are the file it opened. A descriptor number is only a number:
// should anything in the process close it, the number names another file,
// whose poll reports nothing. Every use checks it still names this file.
type mountTable struct {
	fd       int
	dev, ino uint64
	t        userspaceMounts
}

// stillOurs reports whether e.fd still names the mountinfo e opened.
func (e *mountTable) stillOurs() bool {
	var st unix.Stat_t
	return unix.Fstat(e.fd, &st) == nil && st.Dev == e.dev && st.Ino == e.ino
}

// maxMountTables bounds the descriptors the cache holds. Past it the cache
// starts over: a re-read costs a procfs read, never a filesystem request.
const maxMountTables = 256

// mountTables caches tables by mount namespace (the /proc/<pid>/ns/mnt link).
// A mountinfo leaves out the mounts outside the root of the process it was
// opened from, so a table can lack an id another process of the namespace
// can reach; a lookup that misses reads the table afresh from the pid it is
// asking for (servedByMountID), so a missing id costs a read, never a mount.
var mountTables = struct {
	sync.Mutex
	byKey map[string]*mountTable
}{byKey: map[string]*mountTable{}}

// parseMountinfo reads a /proc/<pid>/mountinfo (proc(5)): "id parent
// major:minor root point options [optional...] - fstype source super".
func parseMountinfo(b []byte) userspaceMounts {
	t := userspaceMounts{ids: map[int]bool{}}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		sep := -1
		for i, x := range f {
			if x == "-" {
				sep = i
				break
			}
		}
		if len(f) < 5 || sep < 0 || sep+1 >= len(f) {
			continue
		}
		id, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		t.ids[id] = isUserspaceFSType(f[sep+1])
	}
	return t
}

// mountsOf returns pid's mount table, current as of this call: a cached
// table is used only while it is still the file it read and poll says its
// namespace has not changed; anything else reads the table afresh from pid.
// fresh skips the cache. A mount made after the check and before the
// caller's next step is not seen; the window is one syscall wide, and the
// mounting tracee must also have started serving and stopped before this
// thread looks.
func mountsOf(pid int, fresh bool) (userspaceMounts, bool) {
	key, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", pid))
	if err != nil {
		return userspaceMounts{}, false
	}
	mountTables.Lock()
	defer mountTables.Unlock()
	if e, ok := mountTables.byKey[key]; ok {
		ours := e.stillOurs()
		if ours && !fresh {
			if !mountsChanged(e.fd) {
				return e.t, true
			}
			if t, err := readMountinfo(e.fd); err == nil {
				e.t = t
				return t, true
			}
		}
		// A number that names another file is not ours to close.
		if ours {
			_ = unix.Close(e.fd)
		}
		delete(mountTables.byKey, key)
	}
	fd, err := unix.Open(fmt.Sprintf("/proc/%d/mountinfo", pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return userspaceMounts{}, false
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return userspaceMounts{}, false
	}
	t, err := readMountinfo(fd)
	if err != nil {
		_ = unix.Close(fd)
		return userspaceMounts{}, false
	}
	if len(mountTables.byKey) >= maxMountTables {
		for k, e := range mountTables.byKey {
			if e.stillOurs() {
				_ = unix.Close(e.fd)
			}
			delete(mountTables.byKey, k)
		}
	}
	mountTables.byKey[key] = &mountTable{fd: fd, dev: st.Dev, ino: st.Ino, t: t}
	return t, true
}

// mountsChanged reports whether the namespace behind an open mountinfo had a
// mount or unmount since the last report. When poll itself fails it says
// changed, so the caller re-reads rather than trust a stale table.
func mountsChanged(fd int) bool {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLPRI}} //nolint:gosec // G115: a descriptor fits int32
	n, err := unix.Poll(fds, 0)
	return err != nil || (n > 0 && fds[0].Revents&(unix.POLLPRI|unix.POLLERR) != 0)
}

// readMountinfo reads an open mountinfo from the start.
func readMountinfo(fd int) (userspaceMounts, error) {
	if _, err := unix.Seek(fd, 0, io.SeekStart); err != nil {
		return userspaceMounts{}, err
	}
	var b []byte
	buf := make([]byte, 64*1024)
	for {
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return userspaceMounts{}, err
		}
		if n == 0 {
			return parseMountinfo(b), nil
		}
		b = append(b, buf[:n]...)
	}
}

// mountIDOf reads the mnt_id of descriptor fd of process pid from procfs.
func mountIDOf(pid, fd int) (int, bool) {
	id, _, ok := fdinfoOf(pid, fd)
	return id, ok
}

// fdinfoOf reads the mnt_id and the inode number (the "ino:" line, Linux
// 5.14 on; 0 when the kernel does not write it) of descriptor fd of process
// pid from procfs. Neither read asks the file's filesystem anything.
func fdinfoOf(pid, fd int) (mntID int, ino uint64, ok bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/%d", pid, fd)) //nolint:gosec // G304: a /proc fdinfo entry
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, found := strings.CutPrefix(line, "mnt_id:"); found {
			id, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return 0, 0, false
			}
			mntID, ok = id, true
		} else if v, found := strings.CutPrefix(line, "ino:"); found {
			ino, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	return mntID, ino, ok
}

// servedByUserspace reports whether the file a /proc magic link of tracee pid
// names (/proc/<pid>/fd/<n>, /proc/<pid>/exe) is on a userspace-served
// filesystem. It opens the link O_PATH, which reaches the file without a
// request to its filesystem, and reads the mount id from its own fdinfo. When
// it cannot tell, it says served: the cost of a wrong yes is a counted gap,
// of a wrong no a hung build. A caller that goes on to use the file takes
// pinKernelServed's pin instead.
func servedByUserspace(pid int, magicLink string) bool {
	pin, ok, served := pinKernelServed(pid, magicLink)
	if ok && !served {
		_ = unix.Close(pin)
	}
	return served
}

// pinKernelServed is servedByUserspace keeping what it checked. For a
// kernel-served file it returns the O_PATH descriptor of that file, which the
// caller reaches it through (pinnedLink) and closes: the tracee's number can
// be given another file, by a sibling sharing its descriptor table, between
// the check and any later use, and the pin cannot. ok is false when there is
// no file to pin (ENOENT: nothing to read, and nothing is read).
func pinKernelServed(pid int, magicLink string) (pin int, ok, served bool) {
	return pinKernelServedIno(pid, magicLink, 0)
}

// pinKernelServedIno is pinKernelServed for a caller that wants one file:
// with wantIno set, a pinned object whose inode number (read from the pin's
// own fdinfo, which asks no filesystem) is another is no file to pin, and is
// answered before the mount table is consulted. A descriptor number the
// tracee closed and reused for a socket, pipe or eventfd names a mount no
// mountinfo lists (sockfs, pipefs, anon_inodefs), and every such lookup read
// the whole table afresh: on a Gradle build in a container that was 61% of
// cilock's CPU, on the event dispatcher, and the events ring overflowed
// (ktorio/ktor, 29.6M events dropped). Without the "ino:" line (before
// Linux 5.14) the table answers as before.
func pinKernelServedIno(pid int, magicLink string, wantIno uint64) (pin int, ok, served bool) {
	fd, err := unix.Open(magicLink, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, false, servedOnOpenError(err)
	}
	id, ino, idOK := fdinfoOf(os.Getpid(), fd)
	if idOK && wantIno != 0 && ino != 0 && ino != wantIno {
		_ = unix.Close(fd)
		return -1, false, false
	}
	if !idOK || servedByMountID(pid, id) {
		_ = unix.Close(fd)
		return -1, true, true
	}
	return fd, true, false
}

// pinnedLink names a pin for an open, stat or read: the magic link of this
// process's descriptor, which jumps to that very object.
func pinnedLink(pin int) string {
	return fmt.Sprintf("/proc/self/fd/%d", pin)
}

// servedByMountID reports whether mount id is userspace-served, from pid's
// table. An id the cached table does not know is read once more afresh from
// pid; one still unknown is served.
func servedByMountID(pid, id int) bool {
	if servedByMountIDHook != nil {
		servedByMountIDHook()
	}
	for _, fresh := range []bool{false, true} {
		t, ok := mountsOf(pid, fresh)
		if !ok {
			return true
		}
		if user, known := t.ids[id]; known {
			return user
		}
	}
	return true
}

// servedByMountIDHook, when set, runs at each servedByMountID call. Tests
// count the mount-table lookups with it.
var servedByMountIDHook func()

// servedOnOpenError is the guard's answer when the O_PATH open of the magic
// link fails. ENOENT means there is no such descriptor or executable, and
// every later step fails the same way in procfs. Any other failure (EMFILE,
// ENFILE, ENOMEM) says nothing about the file while the caller's next step,
// a stat, would ask its filesystem: so it answers served, a counted gap.
func servedOnOpenError(err error) bool {
	return !errors.Is(err, unix.ENOENT)
}

// programServed resolves the exec'd name program as tracee pid sees it, by
// the walk the stop thread uses (which stops on a userspace-served mount),
// and returns an O_PATH pin of the object it resolved, for the caller to
// stat and read through (pinnedLink) and close. served is true, and there
// is no pin, when the walk stopped on such a mount or could not tell, and
// when the tracee has no view: its name cannot be walked, so it is not
// measured. A relative name is walked from the tracee's cwd with its
// components as given: ".." is the walk's to resolve, after any link before
// it.
func programServed(pid int, program string) (int, bool) {
	view, ok := traceeView(pid)
	if !ok {
		return -1, true
	}
	path := program
	if !filepath.IsAbs(program) {
		cwd, ok := readMagicLink(pid, view, fmt.Sprintf("/proc/%d/cwd", pid))
		if !ok {
			return -1, true
		}
		path = cwd + "/" + program
	}
	_, pin, w := walkTraceeName(pid, view, path, true)
	if w != walkResolved {
		return -1, true
	}
	return pin, false
}
