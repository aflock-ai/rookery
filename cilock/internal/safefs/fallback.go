// Copyright 2026 TestifySec, Inc.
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

package safefs

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The fallbacks here run only when openat2 returned ENOSYS. systemd's
// RestrictSUIDSGID= returns that on purpose (src/shared/seccomp-util.c,
// seccomp_restrict_sxid): it cannot read openat2's open_how, so it makes
// callers use openat, whose mode argument it can filter. Each fallback keeps
// what the RESOLVE_ flags of its openat2 call refuse; every other errno from
// openat2 is returned as it was.

// beneathResolve is every flag openBeneath's fallback knows how to keep.
const beneathResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV

// openBeneath opens the one component name under dir with how, through
// openat2, or through openat when openat2 is ENOSYS. The fallback keeps:
//
//	RESOLVE_BENEATH      name is one component, not "", "." or "..", so it cannot climb
//	RESOLVE_NO_SYMLINKS  O_NOFOLLOW, and an O_PATH open that returned a symlink itself is refused
//	RESOLVE_NO_XDEV      the result must have dir's mount id (statx STATX_MNT_ID)
//
// A call without BENEATH and NO_SYMLINKS, or with a flag not listed, is
// refused rather than opened with less than it asked for.
func openBeneath(dir int, name string, how *unix.OpenHow) (int, error) {
	fd, err := openat2(dir, name, how)
	if !errors.Is(err, unix.ENOSYS) {
		return fd, err
	}
	need := uint64(unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS)
	if how.Resolve&^beneathResolve != 0 || how.Resolve&need != need {
		return -1, fmt.Errorf("openat2 is unavailable and openat cannot keep resolve flags %#x", how.Resolve)
	}
	if !oneComponent(name) {
		return -1, fmt.Errorf("%q is not one path component", name)
	}
	fd, err = unix.Openat(dir, name, int(how.Flags)|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(how.Mode)) // #nosec G115 -- open flags and mode fit
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
		err = unix.ELOOP
	}
	if err == nil && how.Resolve&unix.RESOLVE_NO_XDEV != 0 {
		err = sameMount(dir, fd)
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// oneComponent reports whether name names an entry of its directory and
// nothing else: not empty, not "." or "..", no slash.
func oneComponent(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsRune(name, '/')
}

// sameMount refuses unless a and b are on one mount. st_dev would miss a
// bind mount of the same filesystem; the mount id does not.
func sameMount(a, b int) error {
	var sa, sb unix.Statx_t
	for _, s := range []struct {
		fd int
		st *unix.Statx_t
	}{{a, &sa}, {b, &sb}} {
		if err := unix.Statx(s.fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, s.st); err != nil {
			return err
		}
		if s.st.Mask&unix.STATX_MNT_ID == 0 {
			return errors.New("the kernel reports no mount id, so a mount crossing cannot be ruled out")
		}
	}
	if sa.Mnt_id != sb.Mnt_id {
		return unix.EXDEV
	}
	return nil
}

// maxHops is the kernel's MAXSYMLINKS.
const maxHops = 40

// openNoMagic opens name as openat2(AT_FDCWD, name, RESOLVE_NO_MAGICLINKS)
// does when openat2 is ENOSYS. It resolves name itself, one component at a
// time with O_PATH|O_NOFOLLOW, and follows each ordinary symlink by reading
// it, as usr-merge /bin and npm bins need. Every magic link is a procfs
// symlink, so any symlink in a procfs directory is refused (with it /proc/self,
// which no agent sits behind). The descriptor it returns must then be
// reachable from / by a walk with no symlink at all and end at the same dev
// and inode, so a deleted file or one in another mount namespace is refused.
func openNoMagic(name string, flags int) (int, error) {
	r := resolver{dir: -1}
	defer r.close()
	if err := r.chdir(name); err != nil {
		return -1, err
	}
	fd, err := r.open(name, flags)
	if err != nil {
		return -1, err
	}
	if err = rootReaches(fd); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// resolver holds the directory a walk has reached.
type resolver struct{ dir, hops int }

func (r *resolver) close() {
	if r.dir >= 0 {
		_ = unix.Close(r.dir)
	}
}

// chdir starts the walk at / for an absolute p, else at the working directory.
func (r *resolver) chdir(p string) error {
	start := "."
	if strings.HasPrefix(p, "/") {
		start = "/"
	}
	fd, err := unix.Open(start, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	r.close()
	r.dir = fd
	return nil
}

// components splits p. Every "." is kept and a trailing slash adds one, so
// a component with anything after it must be a directory, as the kernel
// requires: "agent/." and "agent/" are ENOTDIR for a file named agent.
// Only empty components ("//") are dropped; they require nothing.
func components(p string) []string {
	out := make([]string, 0, strings.Count(p, "/")+2)
	for _, c := range strings.Split(p, "/") {
		if c != "" {
			out = append(out, c)
		}
	}
	if strings.HasSuffix(p, "/") || len(out) == 0 {
		out = append(out, ".")
	}
	return out
}

// open walks p from r.dir and opens its last component with flags.
func (r *resolver) open(p string, flags int) (int, error) {
	todo := components(p)
	for len(todo) > 0 {
		name := todo[0]
		todo = todo[1:]
		fd, err := unix.Openat(r.dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, fmt.Errorf("%s: %w", name, err)
		}
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
		switch {
		case st.Mode&unix.S_IFMT == unix.S_IFLNK:
			target, err := r.follow(fd)
			_ = unix.Close(fd)
			if err != nil {
				return -1, fmt.Errorf("%s: %w", name, err)
			}
			todo = append(components(target), todo...)
		case len(todo) == 0:
			_ = unix.Close(fd)
			return unix.Openat(r.dir, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		case st.Mode&unix.S_IFMT != unix.S_IFDIR:
			_ = unix.Close(fd)
			return -1, fmt.Errorf("%s: %w", name, unix.ENOTDIR)
		default:
			_ = unix.Close(r.dir)
			r.dir = fd
		}
	}
	return -1, unix.ENOENT
}

// follow reads the symlink link, refusing one in a procfs directory and the
// hop past maxHops, and moves to / when the target is absolute.
func (r *resolver) follow(link int) (string, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(r.dir, &fs); err != nil {
		return "", err
	}
	if fs.Type == unix.PROC_SUPER_MAGIC {
		return "", errors.New("a symlink in procfs may be a magic link, refused")
	}
	if r.hops++; r.hops > maxHops {
		return "", unix.ELOOP
	}
	buf := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(link, "", buf)
	if err != nil {
		return "", err
	}
	if n >= len(buf) {
		return "", unix.ENAMETOOLONG
	}
	target := string(buf[:n])
	if strings.HasPrefix(target, "/") {
		return target, r.chdir(target)
	}
	return target, nil
}

// rootReaches refuses fd unless the path the kernel records for it is
// absolute, not deleted, and a symlink-free walk from / ends at fd's own
// dev and inode. Only fd is ever returned; the walk opens nothing by path
// that is read or run.
func rootReaches(fd int) error {
	real, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil || !strings.HasPrefix(real, "/") || strings.HasSuffix(real, " (deleted)") {
		return fmt.Errorf("the opened file has no path from / (%q)", real)
	}
	last, err := walk(real, func(_, _ *unix.Stat_t, _ string) error { return nil })
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return err
	}
	if last.Dev != st.Dev || last.Ino != st.Ino {
		return fmt.Errorf("%s no longer names the opened file", real)
	}
	return nil
}
