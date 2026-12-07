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
	"sort"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"golang.org/x/sys/unix"
)

// inheritedFiles lists the regular files the build will inherit open from
// cilock: every descriptor above stdio without close-on-exec (os/exec replaces
// 0-2 with the child's own stdio), as "path (fd N, mode)". A read or write
// through one of them makes no open for any tracer or for fanotify to see, so
// the trace records it as a coverage gap that names each file (#15638), except
// those a tracer seeded as reads at attach (seedInheritedReads). Called
// immediately before the build starts.
func inheritedFiles() []string {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return []string{fmt.Sprintf("(descriptors unreadable: %v)", err)}
	}
	var fds []int
	for _, e := range ents {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			fds = append(fds, fd)
		}
	}
	sort.Ints(fds)
	var out []string
	for _, fd := range fds {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC != 0 {
			continue // closed since the listing (the listing's own fd), or not inherited
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			continue
		}
		link, err := procReadlink("/proc/self/fd/" + strconv.Itoa(fd))
		path := recordedPath(link)
		if err != nil {
			path = "(unnamed)"
		}
		mode := "read"
		if fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); err == nil {
			switch fl & unix.O_ACCMODE {
			case unix.O_WRONLY:
				mode = "write"
			case unix.O_RDWR:
				mode = "read-write"
			}
		}
		out = append(out, inheritedFileEntry(path, fd, mode))
	}
	return out
}

// seedInheritedReads hashes every regular file pid holds open for reading
// right now, through its own descriptor, for a tracer to record as a material
// the way it records an open's exit (#15628). Call it with pid held before
// its first instruction (ptrace's post-exec stop), so what is hashed is what
// the build will read; a descriptor opened by the trace itself would be
// recorded twice, harmlessly. Shared by every Linux tracer.
//
// A descriptor is left out, and so stays in the files-inherited gap, when it
// is write-only or O_PATH (nothing can be read through it), its flags cannot
// be read, its name is not an absolute path that still names the same file
// (deleted, another mount namespace, a memfd), or the hash fails. Never a
// guess: what is returned names a file the descriptor provably refers to.
func seedInheritedReads(pid int, digest func(*os.File) (cryptoutil.DigestSet, fileIdentity, bool, error)) []inheritedRead {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []inheritedRead
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		link := dir + "/" + e.Name()
		acc, ok := fdAccessMode(fmt.Sprintf("/proc/%d/fdinfo/%d", pid, fd))
		if !ok || acc == unix.O_WRONLY {
			continue
		}
		// Stat'ed, opened and named only once its mount is decided
		// kernel-served, and through the pin of what was decided: a file a
		// tracee serves is not asked anything from the stop thread (#24814).
		pin, ok, served := pinKernelServed(pid, link)
		if !ok || served {
			continue
		}
		r, ok := seedPinned(pin, link, digest)
		_ = unix.Close(pin)
		if !ok {
			continue
		}
		r.fd, r.readOnly = fd, acc == unix.O_RDONLY
		out = append(out, r)
	}
	return out
}

// seedPinned is seedOne for pin, an O_PATH descriptor of link's file
// decided kernel-served.
func seedPinned(pin int, link string, digest func(*os.File) (cryptoutil.DigestSet, fileIdentity, bool, error)) (inheritedRead, bool) {
	obj := pinnedLink(pin)
	if !isRegularFile(obj) {
		// Not opened at all when it is a device or FIFO: an open of one
		// can have effects of its own.
		return inheritedRead{}, false
	}
	f, err := openForHashing(obj)
	if err != nil {
		return inheritedRead{}, false
	}
	defer func() { _ = f.Close() }()
	return seedOne(f, link, digest)
}

// seedOne hashes f, a fresh open of link, and names it by link's target when
// that path names the same file. The path is walked one decided component
// at a time (walkTraceeName, in cilock's own view), so a name that crosses
// a userspace-served mount is not looked up there, and is not seeded.
func seedOne(f *os.File, link string, digest func(*os.File) (cryptoutil.DigestSet, fileIdentity, bool, error)) (inheritedRead, bool) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return inheritedRead{}, false
	}
	name, err := procReadlink(link)
	if err != nil || !filepath.IsAbs(name) || !walkNamesSameFile(info, name) {
		return inheritedRead{}, false
	}
	d, id, idOK, err := digest(f)
	if err != nil {
		return inheritedRead{}, false
	}
	// Recorded in the tracers' form, so it joins the paths their events carry.
	return inheritedRead{path: recordedPath(name), d: d, id: id, idOK: idOK}, true
}

// walkNamesSameFile is namesSameFile by the checked walk: path, every link
// followed, reaches the file info describes, and no step of the walk landed
// on a mount before the mount table called it kernel-served.
func walkNamesSameFile(info os.FileInfo, path string) bool {
	_, pin, w := walkTraceeName(os.Getpid(), "", path, true)
	if w != walkResolved {
		return false
	}
	defer func() { _ = unix.Close(pin) }()
	return namesSameFile(info, pinnedLink(pin))
}

// fdAccessMode is the access mode of an open file from its fdinfo "flags:"
// line, with O_PATH reported as O_WRONLY (no read through it either).
func fdAccessMode(fdinfo string) (int, bool) {
	b, err := procReadFdinfo(fdinfo)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		v, ok := strings.CutPrefix(line, "flags:")
		if !ok {
			continue
		}
		f, err := strconv.ParseUint(strings.TrimSpace(v), 8, 32)
		if err != nil {
			return 0, false
		}
		if int(f)&unix.O_PATH != 0 {
			return unix.O_WRONLY, true
		}
		return int(f) & unix.O_ACCMODE, true //nolint:gosec // parsed with a 32-bit bound
	}
	return 0, false
}
