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
	"sync/atomic"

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
// /proc/<pid>/fdinfo and /proc/<pid>/mountinfo. Landing on the file is not
// free: an O_PATH open (of a magic link, or of a name a mount sits on) sends
// no open, but with syscall auditing on (auditd running, the Ubuntu and RHEL
// default) the kernel's audit_inode reads the landed inode's
// security.capability, a GETXATTR request to its server (#24676). So the
// mount is decided before the landing: a descriptor's from the tracee's own
// fdinfo, an image's from its mapping's device (imageDevServed, #24684), a
// name's by stopping at the mount (RESOLVE_NO_XDEV) and asking the mount
// table what is mounted there (mountAt). A root or cwd link, and an image
// its mappings do not decide, has no such source: it is landed on off the
// stop thread under a deadline (landOffThread, #24828). A decided link is
// landed on there too, since its object can change between the decision
// and the landing (a dup2 onto the number, #24684).
// Every use of a userspace-served file is recorded as an unhashed open with
// reasonUserspaceFS (the opens-unhashed gap), never silently dropped; one
// whose mount could not be decided at all is recorded the same way with
// reasonUndecidedFS (#24816).

// reasonUserspaceFS is the UnhashedOpen reason for a file on a filesystem
// served from userspace.
const reasonUserspaceFS = "served by a userspace filesystem (FUSE), which a traced process may be serving; not read on the tracer thread"

// reasonUndecidedFS is the UnhashedOpen reason for a file whose filesystem
// could not be decided: a mount no mount table lists (a lazily unmounted
// one), a landing that did not return by its deadline, or a descriptor or
// fdinfo that could not be read. It is answered as served, a counted gap,
// but the trace does not claim a userspace filesystem serves it (#24816).
const reasonUndecidedFS = "filesystem not decided: its mount is in no mount table, its landing did not return in time, or it could not be read; it may be served from userspace, so it is not read on the tracer thread"

// servedReason is the reason a served answer is recorded under: known says
// a mount table or a mapping's device decided the file userspace-served.
func servedReason(known bool) string {
	if known {
		return reasonUserspaceFS
	}
	return reasonUndecidedFS
}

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
	// at is where each mount sits: its parent mount and its mount point.
	at map[int]mountPlace
	// byName lists the mounts by the last component of their mount point.
	byName map[string][]int
	// devs is every superblock's device (mountinfo's major:minor), true when
	// one of its mounts is userspace-served: the filesystem type belongs to
	// the superblock, so a device answers for every mount of it.
	devs map[string]bool
}

// mountPlace is a mountinfo line's parent mount id and mount point
// (unescaped, as seen from the root of the process the table came from).
type mountPlace struct {
	parent int
	point  string
}

// mountsAt lists the mounts a lookup of name in a directory of mount parent
// can cross into: those whose mount point is named name and whose stack sits
// on parent. A same name in another directory of parent is listed too; the
// caller tells them apart by the whole mount point (mountAt).
func (t userspaceMounts) mountsAt(parent int, name string) []int {
	var ids []int
	for _, id := range t.byName[name] {
		if t.stackBase(id) == parent {
			ids = append(ids, id)
		}
	}
	return ids
}

// stackBase is the parent of the bottom mount of the stack id sits in: a
// mount stacked on another has that one as parent and the same mount point.
func (t userspaceMounts) stackBase(id int) int {
	p := t.at[id]
	for range len(t.at) {
		below, ok := t.at[p.parent]
		if !ok || below.point != p.point || p.parent == id {
			break
		}
		id, p = p.parent, below
	}
	return p.parent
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
	t := userspaceMounts{ids: map[int]bool{}, at: map[int]mountPlace{}, byName: map[string][]int{}, devs: map[string]bool{}}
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
		t.devs[f[2]] = t.devs[f[2]] || t.ids[id]
		if parent, err := strconv.Atoi(f[1]); err == nil {
			point := unescapeMountinfo(f[4])
			t.at[id] = mountPlace{parent: parent, point: point}
			t.byName[filepath.Base(point)] = append(t.byName[filepath.Base(point)], id)
		}
	}
	return t
}

// unescapeMountinfo undoes mountinfo's octal escapes (\040 for a space, and
// tab, newline and backslash the same way).
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// openat2Missing is set once openat2 answered ENOSYS (before Linux 5.6).
var openat2Missing atomic.Bool

// errNoOpenat2 is openatNoXDev's answer when openat2 cannot be used.
var errNoOpenat2 = errors.New("openat2 unavailable")

// openatNoXDev opens name in dir O_PATH, not following a final link, and
// fails with EXDEV instead of crossing into a mount there (RESOLVE_NO_XDEV,
// which stops before the mounted root is reached). Without openat2 (ENOSYS
// before Linux 5.6, or EPERM from a seccomp filter that refuses it) it opens
// nothing and answers errNoOpenat2.
func openatNoXDev(dir int, name string) (int, error) {
	if openat2Missing.Load() {
		return -1, errNoOpenat2
	}
	fd, err := unix.Openat2(dir, name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_XDEV})
	switch {
	case errors.Is(err, unix.ENOSYS):
		openat2Missing.Store(true)
		return -1, errNoOpenat2
	case errors.Is(err, unix.EPERM):
		return -1, errNoOpenat2
	}
	return fd, err
}

// landingHook, when set, is called before each open that lands on a
// mount's or a magic link's target. Tests check it is never called for a
// userspace-served one, on any host, auditing or not.
var landingHook func(what string)

// fdinfoEntryHook, when set, replaces the descriptor fdLinkServedAt took for
// descriptor c's fdinfo entry (it owns fd and returns the one to use). A test
// stands in for a mount a build put over the entry with it: the bind itself
// needs a mount namespace no ring that gates main can make (#25315).
var fdinfoEntryHook func(c string, fd int) int

func landing(what string) {
	if landingHook != nil {
		landingHook(what)
	}
}

// mountAt reports what is mounted at name in directory dir (an O_PATH
// descriptor of this process on a kernel-served mount), from pid's mount
// table and without a lookup of name: with auditing on, landing there asks
// the mounted filesystem for the inode's security.capability (#24676).
// crossing says the kernel reported a mount there (EXDEV); without it name
// may be no mount at all. known is false when the table has no mount there.
// served is true when a userspace-served mount is what a lookup would land
// on, or might be and cannot be told apart. A mount made at name after the
// table was checked is not seen; the window is one syscall wide, as in
// mountsOf.
func mountAt(pid, dir int, name string, crossing bool) (served, known bool) {
	parent, ok := mountIDOf(os.Getpid(), dir)
	if !ok {
		return true, true
	}
	t, ok := mountsOf(pid, false)
	if !ok {
		return true, true
	}
	served, known = t.classify(parent, name, "", false)
	if (known && !served) || (!known && !crossing) {
		return served, known
	}
	// A userspace mount of that name, or a crossing the table does not
	// list: read afresh (a rename above a mount changes its mount point
	// without a poll report) and match the whole mount point, the walk's
	// directory as pid sees it.
	if t, ok = mountsOf(pid, true); !ok {
		return true, true
	}
	point, ok := pointInView(pid, dir, name)
	return t.classify(parent, name, point, ok)
}

// classify answers mountAt from one table: from the mounts a lookup of name
// in a directory of mount parent can land on (topsAt), those at point when
// pointOK, else all of them. served when one of them is userspace-served;
// known when there is one.
func (t userspaceMounts) classify(parent int, name, point string, pointOK bool) (served, known bool) {
	for _, id := range t.topsAt(parent, name) {
		if pointOK && t.at[id].point != point {
			continue
		}
		if t.ids[id] {
			return true, true
		}
		known = true
	}
	return false, known
}

// topsAt is mountsAt without the mounts another covers: a lookup lands on
// the top of a stack and asks the mounts below it nothing (a checkout
// bind-mounted over a FUSE workspace is read from the bind mount). A mount
// stacked on another has the same mount point, so it is in the same list.
func (t userspaceMounts) topsAt(parent int, name string) []int {
	all := t.mountsAt(parent, name)
	var tops []int
	for _, id := range all {
		covered := false
		for _, o := range all {
			if o != id && t.at[o].parent == id && t.at[o].point == t.at[id].point {
				covered = true
				break
			}
		}
		if !covered {
			tops = append(tops, id)
		}
	}
	return tops
}

// pointInView is the mount point name in directory dir would be, as pid's
// mountinfo writes it: relative to pid's root. Both paths come from procfs
// readlinks (d_path), which ask no filesystem.
func pointInView(pid, dir int, name string) (string, bool) {
	d, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", dir))
	if err != nil || !filepath.IsAbs(d) {
		return "", false
	}
	root, err := os.Readlink(fmt.Sprintf("/proc/%d/root", pid))
	if err != nil || !filepath.IsAbs(root) {
		return "", false
	}
	if root != "/" {
		rel, ok := strings.CutPrefix(d, root)
		if !ok || (rel != "" && rel[0] != '/') {
			return "", false
		}
		d = "/" + strings.TrimPrefix(rel, "/")
	}
	return filepath.Join(d, name), true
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
			// A mount or unmount may have taken a userspace filesystem
			// away from a stalled landing's link.
			forgetStalledLandings()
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
	mntID, ino, err := fdinfoAt(fmt.Sprintf("/proc/%d/fdinfo/%d", pid, fd))
	return mntID, ino, err == nil
}

// fdinfoPathOf is the fdinfo entry of a descriptor magic link
// (/proc/<pid>/fd/<n>, /proc/self/fd/<n>); false for any other link.
func fdinfoPathOf(magicLink string) (string, bool) {
	rest, ok := strings.CutPrefix(magicLink, "/proc/")
	if !ok {
		return "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] != "fd" {
		return "", false
	}
	if _, err := strconv.Atoi(parts[2]); err != nil {
		return "", false
	}
	return "/proc/" + parts[0] + "/fdinfo/" + parts[2], true
}

// fdinfoAt reads the mnt_id and inode number from an fdinfo entry; an entry
// with no mnt_id line is an error.
func fdinfoAt(path string) (mntID int, ino uint64, err error) {
	b, err := procReadFdinfo(path)
	if err != nil {
		return 0, 0, err
	}
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			id, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return 0, 0, err
			}
			mntID, found = id, true
		} else if v, ok := strings.CutPrefix(line, "ino:"); ok {
			ino, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	if !found {
		return 0, 0, fmt.Errorf("%s: no mnt_id", path)
	}
	return mntID, ino, nil
}

// fdLinkServedAt decides the procfs link c in dir, a held directory of
// cilock's procfs, when c is a descriptor link (dir a <pid>/fd or a task's
// fd directory): from the fdinfo entry beside it, reached from dir itself
// so a procfs mounted elsewhere is read where it is, and before anything
// opens the link. Each step to the entry is the checked walk's (traceeWalk
// step), so a mount the build put over fdinfo or over the entry is decided
// before it is landed on. served when the descriptor's mount is
// userspace-served, or the entry cannot be reached, decided or read (a
// descriptor gone since included: its open fails too); false for every
// other link (cwd, root, exe, map_files: no fdinfo directory beside them, or
// a name that is no number), which the caller opens and checks after.
func fdLinkServedAt(pid, dir int, c string) bool {
	if _, err := strconv.Atoi(c); err != nil {
		return false
	}
	// The entry must be the one beside the link: every step stays on dir's
	// own procfs mount. A mount over fdinfo or over the entry (a bind of
	// another descriptor's entry would name another file's mount) is no
	// answer, and the link is refused.
	home, ok := mountIDOf(os.Getpid(), dir)
	if !ok {
		return true
	}
	d, err := unix.FcntlInt(uintptr(dir), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return true
	}
	w := &traceeWalk{dirs: []int{d}}
	defer w.close()
	sameMount := func(fd int) bool {
		id, ok := mountIDOf(os.Getpid(), fd)
		return ok && id == home
	}
	for _, name := range []string{"..", "fdinfo"} {
		fd, res := w.step(pid, name)
		if res == walkFailed && name == "fdinfo" {
			return false // no fdinfo beside dir: not a descriptor directory
		}
		if res != walkResolved {
			return true
		}
		w.push(fd)
		if !sameMount(fd) {
			return true
		}
	}
	if kind, _ := procfsAt(w.top()); kind != procfsOurs {
		return true
	}
	info, res := w.step(pid, c)
	if res != walkResolved {
		return true
	}
	if fdinfoEntryHook != nil {
		info = fdinfoEntryHook(c, info)
	}
	defer func() { _ = unix.Close(info) }()
	if !sameMount(info) {
		return true
	}
	id, _, err := fdinfoAt(fmt.Sprintf("/proc/self/fd/%d", info))
	return err != nil || servedByMountID(pid, id)
}

// servedByUserspace reports whether the file a /proc magic link of tracee pid
// names (/proc/<pid>/fd/<n>, /proc/<pid>/exe) is on a userspace-served
// filesystem: for a descriptor's link from the tracee's fdinfo, for any
// other from the fdinfo of an O_PATH open of the link. When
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
	pin, ok, served, _ = pinKernelServedWhy(pid, magicLink, 0)
	return pin, ok, served
}

// pinKernelServedReason is pinKernelServed with the reason a served answer
// is recorded under (reasonUserspaceFS or reasonUndecidedFS).
func pinKernelServedReason(pid int, magicLink string) (pin int, ok, served bool, why string) {
	return pinKernelServedWhy(pid, magicLink, 0)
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
	pin, ok, served, _ = pinKernelServedWhy(pid, magicLink, wantIno)
	return pin, ok, served
}

// pinKernelServedWhy is pinKernelServedIno with the reason a served answer
// is recorded under: reasonUserspaceFS when a mount table or the image's
// mappings decided the file userspace-served, reasonUndecidedFS when nothing
// decided it (#24816). why is "" when served is false.
func pinKernelServedWhy(pid int, magicLink string, wantIno uint64) (pin int, ok, served bool, why string) {
	// A descriptor's link is decided from the tracee's fdinfo before it is
	// opened: the open lands on the file, which under auditing asks a
	// userspace server for its security.capability (#24676). The pin's own
	// fdinfo below re-checks what the open reached. A sibling sharing the
	// descriptor table can dup2 a FUSE file onto the number between the
	// check and the open (and a sibling thread's execve can replace an
	// image), so a decided link is landed on off the stop thread too, under
	// the same deadline as an undecided one: a landing the swap sent to a
	// stopped server is answered served, never waited for (#24684). Nothing
	// is taken from the tracee (pidfd_getfd): a writer held even for a
	// moment makes the build's exec of the file fail ETXTBSY.
	cleared := -1 // the mount id the tracee's fdinfo showed kernel-served
	decided := false
	if info, isFD := fdinfoPathOf(magicLink); isFD {
		id, ino, err := fdinfoAt(info)
		if err != nil {
			served, why := undecidedOnOpenError(err)
			return -1, false, served, why
		}
		if wantIno != 0 && ino != 0 && ino != wantIno {
			return -1, false, false, ""
		}
		if served, known := mountServed(pid, id); served {
			return -1, true, true, servedReason(known)
		}
		cleared, decided = id, true
	} else if owner, isExe := procExeLink(magicLink); isExe {
		// An image is decided from its mapping's device; undecided, it is
		// landed on off the stop thread and re-checked below.
		if target, err := os.Readlink(magicLink); err == nil {
			var served bool
			if served, decided = imageDevServed(owner, target); decided && served {
				return -1, true, true, reasonUserspaceFS
			}
		}
	}
	var fd int
	var err error
	if decided {
		// Unkeyed: a decided link stalls only when it was swapped after
		// its check, which says nothing about the next landing of its text.
		landing(magicLink)
		fd, err = landOffThread(pid, unix.AT_FDCWD, magicLink, "")
	} else {
		// A root or cwd link (or an undecided image) has no mount to read
		// before the landing (#24828): it lands on another thread, and one
		// that does not return in time is served.
		fd, err = landLinkOffThread(pid, magicLink)
	}
	if errors.Is(err, errLandingStalled) {
		return -1, true, true, reasonUndecidedFS
	}
	if err != nil {
		served, why := undecidedOnOpenError(err)
		return -1, false, served, why
	}
	id, ino, idOK := fdinfoOf(os.Getpid(), fd)
	if idOK && wantIno != 0 && ino != 0 && ino != wantIno {
		_ = unix.Close(fd)
		return -1, false, false, ""
	}
	if !idOK {
		_ = unix.Close(fd)
		return -1, true, true, reasonUndecidedFS
	}
	if id != cleared {
		if served, known := mountServed(pid, id); served {
			_ = unix.Close(fd)
			return -1, true, true, servedReason(known)
		}
	}
	return fd, true, false, ""
}

// procExeLink is the pid of a /proc/<pid>/exe link.
func procExeLink(magicLink string) (int, bool) {
	rest, ok := strings.CutPrefix(magicLink, "/proc/")
	if !ok {
		return 0, false
	}
	p, ok := strings.CutSuffix(rest, "/exe")
	if !ok {
		return 0, false
	}
	pid, err := strconv.Atoi(p)
	return pid, err == nil
}

// imageDevServed decides pid's image, whose exe link reads target, from the
// device of its mappings in /proc/<pid>/maps (procfs; the lines whose name
// is target): the superblock's, exact whatever is mounted over the image's
// directory since. served when one of those devices is a userspace-served
// superblock in pid's table or this process's (mount ids and devices are
// system-wide); decided is false, and the caller opens and re-checks as
// before, when no mapping names target or a device is in neither table (a
// memfd's internal mount). Same-named mappings with other devices (one
// file mapped, then another put at its name) are each decided, so any
// FUSE one makes the image served.
func imageDevServed(pid int, target string) (served, decided bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid)) //nolint:gosec // G304: a procfs file
	if err != nil {
		return false, false
	}
	devs := mappedDevs(b, target)
	if len(devs) == 0 {
		return false, false
	}
	var tables []userspaceMounts
	for _, owner := range []int{pid, os.Getpid()} {
		if t, ok := mountsOf(owner, false); ok {
			tables = append(tables, t)
		}
	}
	decided = true
	for _, dev := range devs {
		known := false
		for _, t := range tables {
			if user, ok := t.devs[dev]; ok {
				if user {
					return true, true
				}
				known = true
				break
			}
		}
		decided = decided && known
	}
	return false, decided
}

// mappedDevs lists the devices (as mountinfo writes them, decimal
// major:minor) of the mappings in maps named target. maps escapes a newline
// in a name as \012 and nothing else.
func mappedDevs(maps []byte, target string) []string {
	want := strings.ReplaceAll(target, "\n", `\012`)
	seen := map[string]bool{}
	var devs []string
	for _, line := range strings.Split(string(maps), "\n") {
		f := strings.SplitN(line, " ", 6)
		if len(f) != 6 || strings.TrimLeft(f[5], " ") != want {
			continue
		}
		major, minor, ok := strings.Cut(f[3], ":")
		hi, err1 := strconv.ParseUint(major, 16, 32)
		lo, err2 := strconv.ParseUint(minor, 16, 32)
		if !ok || err1 != nil || err2 != nil {
			continue
		}
		if dev := fmt.Sprintf("%d:%d", hi, lo); !seen[dev] {
			seen[dev] = true
			devs = append(devs, dev)
		}
	}
	return devs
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
	served, _ := mountServed(pid, id)
	return served
}

// mountServed is servedByMountID saying whether a table decided it: known
// is false, and served true, when no table could be read or none lists id.
func mountServed(pid, id int) (served, known bool) {
	if servedByMountIDHook != nil {
		servedByMountIDHook()
	}
	for _, fresh := range []bool{false, true} {
		t, ok := mountsOf(pid, fresh)
		if !ok {
			return true, false
		}
		if user, listed := t.ids[id]; listed {
			return user, true
		}
	}
	return true, false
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

// undecidedOnOpenError is servedOnOpenError with its reason: a failure that
// says nothing about the file is undecided, never FUSE (#24816).
func undecidedOnOpenError(err error) (served bool, why string) {
	if servedOnOpenError(err) {
		return true, reasonUndecidedFS
	}
	return false, ""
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
