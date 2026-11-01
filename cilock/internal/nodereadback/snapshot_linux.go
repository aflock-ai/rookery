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

package nodereadback

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"golang.org/x/sys/unix"
)

const maxProcFile = 1 << 20

// Snapshot reads the agent's entries through one directory handle on
// /proc/<pid>. The handle is bound to that process, not to the number: once
// it exits every later read through the handle fails, so a reused pid can
// never contribute a file. The host's view comes from /proc/1: its mount
// table is read before and after every denied path is resolved, and a table
// that moved in between, or a path that cannot be resolved, makes the host
// view unavailable rather than pairing paths with a table they never saw.
func Snapshot(pid int) (Files, error) {
	if pid <= 1 {
		return Files{}, fmt.Errorf("pid %d is not an agent", pid)
	}
	dir, err := unix.Open("/proc/"+strconv.Itoa(pid), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return Files{}, fmt.Errorf("opening /proc/%d: %w", pid, err)
	}
	defer func() { _ = unix.Close(dir) }()
	var f Files
	f.Status, f.StatusErr = readAt(dir, "status")
	f.Cgroup, f.CgroupErr = readAt(dir, "cgroup")
	// PID 1's table before the agent's and again (hostView) after it: F1d's
	// host_devs is the union, so a host mount gone between the reads still
	// counts as the host's (alps2-f1d-fresh-run.md, capture order).
	f.HostMountinfoBefore, f.HostMountinfoBeforeErr = readProc(hostTable)
	f.Mountinfo, f.MountinfoErr = readAt(dir, "mountinfo")
	f.NetDev, f.NetDevIno, f.NetDevErr = readAtIno(dir, "net/dev")
	f.HostMountinfo, f.DeniedReal, f.HostMountinfoErr = hostView(readProc, nodeevidence.RequiredDeniedPaths)
	_, f.HostNetDevIno, f.HostNetDevErr = readAtIno(unix.AT_FDCWD, "/proc/1/net/dev")
	return f, nil
}

func readProc(p string) ([]byte, error) { return readAt(unix.AT_FDCWD, p) }

const (
	hostTable = "/proc/1/mountinfo"
	selfTable = "/proc/self/mountinfo"
)

// hostView reads PID 1's mount table, checks that this process sees the
// same table (the same mount namespace and root, so its path lookups land
// in the filesystem the table describes), resolves every denied path, and
// reads PID 1's table again. Any read or resolution error, a table that
// moved, or a view that differs from PID 1's leaves no host view.
func hostView(read func(path string) ([]byte, error), denied []string) ([]byte, []nodeevidence.DeniedReal, error) {
	before, err := read(hostTable)
	if err != nil {
		return nil, nil, err
	}
	mine, err := read(selfTable)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(before, mine) {
		return nil, nil, errors.New("this process does not see PID 1's mount table: another mount namespace or root")
	}
	reals := make([]nodeevidence.DeniedReal, 0, len(denied))
	for _, p := range denied {
		r, rerr := resolve(p)
		if rerr != nil {
			return nil, nil, rerr
		}
		reals = append(reals, r)
	}
	after, err := read(hostTable)
	if err == nil && !bytes.Equal(before, after) {
		err = errors.New("the host mount table changed while denied paths were resolved")
	}
	if err != nil {
		return nil, nil, err
	}
	return before, reals, nil
}

// resolve asks the kernel where p leads: an O_PATH open that follows every
// link, then the descriptor's own name. Nothing is emulated, so no lexical
// "..", trailing "/" or link rule can differ from what a later open would
// see. A path that leads nowhere (ENOENT, ENOTDIR, ELOOP) is Exists false,
// and Real is where it would appear: the kernel-resolved deepest existing
// ancestor plus the absent rest, after following a dangling link at the
// first absent component (/var/run/docker.sock with no socket is
// /run/docker.sock). Any other error, a name with a " (deleted)" suffix, or
// a Real that is not clean and absolute (a link into a file, say) is an
// error: the host view is then unavailable, never "absent".
func resolve(p string) (nodeevidence.DeniedReal, error) {
	if !cleanAbs(p) {
		return nodeevidence.DeniedReal{}, fmt.Errorf("denied path %q is not clean and absolute", p)
	}
	real, exists, err := where(p, 0)
	if err != nil {
		return nodeevidence.DeniedReal{}, fmt.Errorf("resolving %s: %w", p, err)
	}
	if !cleanAbs(real) {
		return nodeevidence.DeniedReal{}, fmt.Errorf("resolving %s: it leads to %q, not a clean absolute path", p, real)
	}
	return nodeevidence.DeniedReal{Path: p, Real: real, Exists: exists}, nil
}

// where returns the real location of the absolute path p and whether it
// exists. hops bounds the dangling links followed, as the kernel's 40 does.
func where(p string, hops int) (string, bool, error) {
	if fd, err := openPath(p); err == nil {
		defer func() { _ = unix.Close(fd) }()
		real, nerr := fdName(fd)
		return real, nerr == nil, nerr
	} else if !leadsNowhere(err) {
		return "", false, err
	}
	comps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i := len(comps) - 1; i >= 0; i-- {
		fd, err := openPath("/" + strings.Join(comps[:i], "/"))
		if err != nil {
			if leadsNowhere(err) {
				continue
			}
			return "", false, err
		}
		base, err := fdName(fd)
		target, lerr := readlinkat(fd, comps[i])
		_ = unix.Close(fd)
		if err != nil {
			return "", false, err
		}
		if lerr != nil && !leadsNowhere(lerr) && !errors.Is(lerr, unix.EINVAL) {
			return "", false, lerr // EACCES, EIO and the rest are not "absent"
		}
		if lerr != nil || hops >= 40 { // absent, or not a link: the rest joins on as written
			return strings.TrimSuffix(base, "/") + "/" + strings.Join(comps[i:], "/"), false, nil
		}
		if !strings.HasPrefix(target, "/") {
			target = strings.TrimSuffix(base, "/") + "/" + target
		}
		real, _, err := where(strings.Join(append([]string{target}, comps[i+1:]...), "/"), hops+1)
		return real, false, err
	}
	return "", false, errors.New("not even / could be opened")
}

// The calls resolve makes, as variables so a test can fail each one.
var (
	openPath   = func(p string) (int, error) { return unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0) }
	readlink   = os.Readlink
	readlinkat = func(dir int, name string) (string, error) {
		buf := make([]byte, unix.PathMax)
		n, err := unix.Readlinkat(dir, name, buf)
		if err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	}
)

// leadsNowhere is the only set of errors that mean a path does not exist.
func leadsNowhere(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP)
}

// fdName is the kernel's name for fd, refused when the inode was unlinked.
func fdName(fd int) (string, error) {
	real, err := readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err == nil && strings.HasSuffix(real, " (deleted)") {
		err = fmt.Errorf("the kernel names it %q", real)
	}
	return real, err
}

// readAt reads one file whole, refusing one larger than maxProcFile rather
// than parsing a truncated copy.
func readAt(dir int, name string) ([]byte, error) {
	b, _, err := readAtIno(dir, name)
	return b, err
}

// readAtIno is readAt plus the inode of the descriptor the bytes came from,
// so an identity and the content it vouches for come from one open.
func readAtIno(dir int, name string) ([]byte, uint64, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("reading %s: %w", name, err)
	}
	file := os.NewFile(uintptr(fd), name) // #nosec G115 -- an fd fits a uintptr
	defer func() { _ = file.Close() }()
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return nil, 0, fmt.Errorf("reading %s: %w", name, err)
	}
	b, err := io.ReadAll(io.LimitReader(file, maxProcFile+1))
	if err == nil && len(b) > maxProcFile {
		err = fmt.Errorf("%s exceeds %d bytes", name, maxProcFile)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("reading %s: %w", name, err)
	}
	return b, st.Ino, nil
}
