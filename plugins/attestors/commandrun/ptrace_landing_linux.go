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
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Landings off the stop thread (#24828).
//
// A tracee's root and cwd links (and an image the mappings could not
// decide) cannot be decided before they are landed on: every source of a
// mount id needs the object itself (statx, fdinfo, name_to_handle_at), and
// a rule over mountinfo's mount points both over-reports (a kernel bind
// mount under a FUSE root) and misses covered or lazily unmounted mounts.
// With syscall auditing on, the landing asks a FUSE server for the
// object's security.capability, and when that server is a tracee stopped
// for the stop thread, a landing on the stop thread never returns.
//
// So the landing runs on another goroutine, and so another thread, while
// the stop thread waits at most landingDeadline. A landing still waiting
// then is stalled: the stop thread records the object as served (a counted
// gap) and goes on, which resumes the server, which answers, and the late
// landing finishes on its own. FUSE's request wait is killable, so a
// landing whose server never answers ends with cilock's exit_group.
//
// A stalled landing's link is remembered by its key (landingKey: the
// link's text, name and namespace), and the next landing of that key waits
// only landingRetryDeadline: a build whose cwd a stopped tracee serves pays
// the long deadline once, not on every relative name. Nothing keyed by a
// link's text ever answers a landing: the text is only a display name, and
// a kernel directory can read the very same text as a FUSE mount over it
// (review rounds 3 to 7), so every landing lands, and a kernel object
// returns in microseconds, well inside the short wait. A key is forgotten
// when its late landings all finish kernel-served, or a mount or unmount is
// seen in a mount table.
//
// The one landing not started is past maxStalledLandings, the landings
// (each a thread) that may be in flight at once, a slot reserved before the
// thread starts and freed when its open returns: without a bound a build
// could make
// cilock start threads until the Go runtime aborts at 10000. That is a
// resource limit, answered as servedOnOpenError answers EMFILE: served, a
// counted gap, since a wrong "served" costs a gap and a wrong "kernel" a
// hung build. It is reached only while that many landings wait on servers
// stopped for long.

// errLandingStalled is landOffThread's answer when the landing did not
// return by its deadline, or maxStalledLandings are waiting.
var errLandingStalled = errors.New("landing did not return by the deadline: a userspace filesystem may be waiting for a stopped tracee")

// landingDeadline is how long, in nanoseconds, the stop thread waits for a
// landing of a key not remembered stalled. A kernel-served landing returns
// in microseconds; the deadline is generous for a loaded host.
var landingDeadline atomic.Int64

// landingRetryDeadline is the wait, in nanoseconds, for a landing of a key
// remembered stalled.
var landingRetryDeadline atomic.Int64

// maxStalledLandings bounds the threads stalled landings hold.
var maxStalledLandings atomic.Int64

func init() {
	landingDeadline.Store(int64(250 * time.Millisecond))
	landingRetryDeadline.Store(int64(20 * time.Millisecond))
	maxStalledLandings.Store(256)
}

// maxStalledKeys bounds the remembered keys; past it those with no landing
// waiting are forgotten.
const maxStalledKeys = 1024

// stall is a remembered key: waiting counts its landings not finished,
// served is set once one finished on a userspace-served object, and gen is
// the generation it was recorded in.
type stall struct {
	waiting int
	served  bool
	gen     uint64
}

// stalledLandings is the remembered keys. gen moves on at every
// invalidation (forgetStalledLandings), so a landing that finishes after
// one settles nothing: what it saw may be gone. waiting counts the landings
// in flight, stalled or not, invalidated or not: each holds a thread.
var stalledLandings = struct {
	sync.Mutex
	keys    map[string]stall
	gen     uint64
	waiting int
}{keys: map[string]stall{}}

// landed is one landing's result.
type landed struct {
	fd  int
	err error
}

// landOffThread opens name in dir O_PATH (a magic link is jumped to its
// object) on another thread, for tracee pid, and returns the descriptor.
// key is the remembered-stall key (landingKey); "" remembers nothing. The
// caller decides the descriptor's mount, as after any landing.
// errLandingStalled says the landing did not return in time, or
// maxStalledLandings are waiting: the object is to be taken as served.
func landOffThread(pid, dir int, name, key string) (int, error) {
	deadline := time.Duration(landingDeadline.Load())
	stalledLandings.Lock()
	_, known := stalledLandings.keys[key]
	gen := stalledLandings.gen // the generation this landing saw
	known = known && key != ""
	// The slot is reserved here, under the lock, so concurrent landings
	// cannot all pass the check and overrun the bound (review round 8).
	full := int64(stalledLandings.waiting) >= maxStalledLandings.Load()
	if !full {
		stalledLandings.waiting++
	}
	stalledLandings.Unlock()
	if full {
		return -1, errLandingStalled
	}
	if known {
		deadline = time.Duration(landingRetryDeadline.Load())
	}
	// The landing gets its own copy of dir: the caller may close its number
	// once it stops waiting, and the number may then name another directory.
	own := dir
	if dir != unix.AT_FDCWD {
		d, err := unix.FcntlInt(uintptr(dir), unix.F_DUPFD_CLOEXEC, 0) //nolint:gosec // G115: a descriptor
		if err != nil {
			releaseLanding()
			return -1, err
		}
		own = d
	}
	done := make(chan landed, 1)
	go func() {
		fd, err := unix.Openat(own, name, unix.O_PATH|unix.O_CLOEXEC, 0)
		if own != unix.AT_FDCWD {
			_ = unix.Close(own)
		}
		done <- landed{fd: fd, err: err}
	}()
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	select {
	case r := <-done:
		releaseLanding()
		return r.fd, r.err
	case <-timer.C:
		// Both may be ready at once, and select picks either: a landing
		// that returned in time is never thrown away (review round 8).
		select {
		case r := <-done:
			releaseLanding()
			return r.fd, r.err
		default:
		}
	}
	stallLanding(key, gen)
	go func() {
		r := <-done
		served := false
		if r.err == nil {
			served = fdServed(pid, r.fd)
			_ = unix.Close(r.fd)
		}
		settleLanding(key, gen, served)
		releaseLanding()
	}()
	return -1, errLandingStalled
}

// releaseLanding frees the slot a landing reserved, once its open returned.
func releaseLanding() {
	stalledLandings.Lock()
	defer stalledLandings.Unlock()
	stalledLandings.waiting--
}

// stallLanding records a landing of key, started in generation gen, that
// did not return in time. One started before an invalidation is not
// recorded: what it landed on may be gone (review round 9), and its late
// result settles nothing.
func stallLanding(key string, gen uint64) {
	stalledLandings.Lock()
	defer stalledLandings.Unlock()
	if key == "" || gen != stalledLandings.gen {
		return
	}
	if len(stalledLandings.keys) >= maxStalledKeys {
		for k, s := range stalledLandings.keys {
			if s.waiting == 0 {
				delete(stalledLandings.keys, k)
			}
		}
	}
	s := stalledLandings.keys[key] // an entry is always of this generation: an invalidation clears them
	s.gen = stalledLandings.gen
	s.waiting++
	stalledLandings.keys[key] = s
}

// settleLanding records that the stalled landing of key recorded in
// generation gen finished, on a userspace-served object or not. The key is
// forgotten once none of its landings waits and none finished served. An
// entry of another generation (an invalidation came between, and perhaps a
// newer landing of the key) is not this landing's to settle.
func settleLanding(key string, gen uint64, served bool) {
	stalledLandings.Lock()
	defer stalledLandings.Unlock()
	s, ok := stalledLandings.keys[key]
	if !ok || s.gen != gen || key == "" {
		return
	}
	s.waiting--
	s.served = s.served || served
	if s.waiting == 0 && !s.served {
		delete(stalledLandings.keys, key)
		return
	}
	stalledLandings.keys[key] = s
}

// landingStalled reports whether key is remembered stalled.
func landingStalled(key string) bool {
	stalledLandings.Lock()
	defer stalledLandings.Unlock()
	_, ok := stalledLandings.keys[key]
	return ok
}

// forgetStalledLandings forgets every remembered key, waiting or not: a
// mount or unmount may have taken the userspace filesystem away from its
// text (an unmounted FUSE workspace whose path is now a kernel directory).
// A landing still waiting finishes into a newer generation and settles
// nothing.
func forgetStalledLandings() {
	stalledLandings.Lock()
	defer stalledLandings.Unlock()
	stalledLandings.gen++
	clear(stalledLandings.keys)
}

// landLinkOffThread is landOffThread for an absolute /proc link name, keyed
// by linkKey.
func landLinkOffThread(pid int, name string) (int, error) {
	return landOffThread(pid, unix.AT_FDCWD, name, linkKey(name))
}

// linkKey is landingKey for an absolute /proc link name, its text read from
// cilock's own procfs (procfsRootFD), never through a lookup that could
// cross a mount; "" when it cannot be read that way (no openat2, or a mount
// in the way), which remembers nothing and reads nothing more.
func linkKey(name string) string {
	rel, ok := strings.CutPrefix(name, "/proc/")
	if !ok {
		return ""
	}
	root, ok := procfsRootFD()
	if !ok {
		return ""
	}
	text, err := procLinkNoXDev(root, rel)
	if err != nil {
		return ""
	}
	return landingKey(root, rel, text)
}

// landingKey is the remembered-stall key of the procfs link name in dir (a
// held directory of cilock's procfs) whose text is text: the text, the
// link's name and the mount namespace of the task the link belongs to. The
// text alone is not enough: a root in another mount namespace, a
// container's, reads "/" as cilock's own does. The namespace is the ns/mnt
// beside the link (cwd, root, exe), or one level up (a map_files link),
// read without crossing a mount (procLinkNoXDev); "" when neither can be,
// which remembers nothing.
func landingKey(dir int, name, text string) string {
	base := filepath.Dir(name)
	for _, ns := range []string{filepath.Join(base, "ns", "mnt"), filepath.Join(base, "..", "ns", "mnt")} {
		if id, err := procLinkNoXDev(dir, ns); err == nil {
			return id + "\x00" + filepath.Base(name) + "\x00" + text
		}
	}
	return ""
}

// procLinkNoXDev reads the symlink name in dir, refusing to cross into any
// mount on the way (openatNoXDev): a build in its own mount namespace can
// mount a FUSE file system over a procfs entry, and a lookup that landed
// there would ask its server from the stop thread (review round 2 on
// #24828). Without openat2 it reads nothing.
func procLinkNoXDev(dir int, name string) (string, error) {
	fd, err := openatNoXDev(dir, name)
	if err != nil {
		return "", err
	}
	defer func() { _ = unix.Close(fd) }()
	return readlinkFd(fd)
}

// procfsRootFD is an O_PATH descriptor of cilock's procfs root, opened once.
var procfsRootFD = sync.OnceValues(func() (int, bool) {
	fd, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, false
	}
	if kind, root := procfsAt(fd); kind != procfsOurs || !root {
		_ = unix.Close(fd)
		return -1, false
	}
	return fd, true
})
