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

// jade:ring local

package safefs

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// failOpenat2 makes every openat2 for the rest of t return errno, as
// systemd's RestrictSUIDSGID= seccomp filter does with ENOSYS, and fails t
// if nothing called it, so a test cannot pass without reaching the seam.
func failOpenat2(t *testing.T, errno unix.Errno) {
	t.Helper()
	var calls atomic.Int32
	orig := sysOpenat2
	sysOpenat2 = func(int, string, *unix.OpenHow) (int, error) {
		calls.Add(1)
		return -1, errno
	}
	t.Cleanup(func() {
		sysOpenat2 = orig
		if calls.Load() == 0 {
			t.Error("openat2 was never called")
		}
	})
}

// Every refusal and every acceptance the openat2 tests pin holds again with
// openat2 ENOSYS: the fallback keeps each call's RESOLVE_ flags.
func TestENOSYSFallbackKeepsEveryOpenat2Verdict(t *testing.T) {
	for name, test := range map[string]func(*testing.T){
		"OpenExecutable refusals":           TestOpenExecutableRefusesEverythingButAnExecutableRegularFile,
		"OpenExecutable follows a symlink":  TestOpenExecutableReadsTheInodeItOpened,
		"CheckOwned walks the real chain":   TestCheckOwnedWalksTheRealChain,
		"MakeLaunchDir makes owner-only":    TestMakeLaunchDirCreatesOwnerOnlyDirsAndRemoveDeletesIt,
		"MakeLaunchDir refuses plants":      TestMakeLaunchDirRefusesAPlantedPathAndLeavesIt,
		"MakeLaunchDir refuses every decoy": TestMakeLaunchDirRefusesADecoyAtEveryLevel,
	} {
		t.Run(name, func(t *testing.T) {
			failOpenat2(t, unix.ENOSYS)
			test(t)
		})
	}
}

// Only ENOSYS takes the fallback. Any other errno from openat2 is returned
// as it was, and nothing is opened.
func TestOnlyENOSYSTakesTheFallback(t *testing.T) {
	exe := writeExe(t, "exe", "#!/bin/sh\n")
	for _, errno := range []unix.Errno{unix.EPERM, unix.EACCES, unix.ELOOP, unix.EXDEV, unix.EINVAL, unix.E2BIG, unix.ENOENT} {
		t.Run(errno.Error(), func(t *testing.T) {
			failOpenat2(t, errno)
			f, err := OpenExecutable(exe)
			require.ErrorIs(t, err, errno)
			require.Nil(t, f)

			dir := pathFD(t, filepath.Dir(exe))
			fd, err := openBeneath(dir, "exe", &unix.OpenHow{Flags: unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
			require.ErrorIs(t, err, errno)
			require.Equal(t, -1, fd)

			ws, _ := openWS(t)
			_, err = ws.MakeLaunchDir(id)
			require.ErrorIs(t, err, errno)
		})
	}
}

// A magic link is refused however it is reached: named directly, through
// /proc/<pid>/root, or behind an ordinary symlink (/dev/fd is one).
func TestENOSYSOpenExecutableRefusesEveryMagicLink(t *testing.T) {
	exe := writeExe(t, "exe", "#!/bin/sh\n")
	held, err := os.Open(exe)
	require.NoError(t, err)
	t.Cleanup(func() { _ = held.Close() })
	fdName := strconv.Itoa(int(held.Fd()))
	hidden := filepath.Join(testhome.OwnedDir(t), "to-proc-fd")
	require.NoError(t, os.Symlink("/proc/self/fd/"+fdName, hidden))

	failOpenat2(t, unix.ENOSYS)
	for _, p := range []string{
		"/proc/self/fd/" + fdName,
		"/proc/thread-self/fd/" + fdName,
		fmt.Sprintf("/proc/%d/root%s", os.Getpid(), exe),
		"/proc/self/exe",
		"/dev/fd/" + fdName,
		hidden,
	} {
		f, err := OpenExecutable(p)
		require.Error(t, err, p)
		require.Nil(t, f, p)
	}
}

// Ordinary links resolve as the kernel would: a relative target with ".."
// (an npm bin), an absolute one, and a chain. A loop and a trailing slash
// on a file are refused.
func TestENOSYSOpenExecutableResolvesOrdinarySymlinks(t *testing.T) {
	root := testhome.OwnedDir(t)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "lib/pkg"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "bin"), 0o755))
	exe := filepath.Join(root, "lib/pkg/agent")
	require.NoError(t, os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755))
	require.NoError(t, os.Symlink("../lib/pkg/agent", filepath.Join(root, "bin/rel")))
	require.NoError(t, os.Symlink(exe, filepath.Join(root, "bin/abs")))
	require.NoError(t, os.Symlink("rel", filepath.Join(root, "bin/chain")))
	require.NoError(t, os.Symlink("loop", filepath.Join(root, "bin/loop")))
	want, err := os.Stat(exe)
	require.NoError(t, err)

	failOpenat2(t, unix.ENOSYS)
	for _, name := range []string{"bin/rel", "bin/abs", "bin/chain", "bin/../lib/pkg/agent", "lib/./pkg/agent"} {
		f, err := OpenExecutable(filepath.Join(root, name))
		require.NoError(t, err, name)
		got, err := f.Stat()
		require.NoError(t, err)
		require.True(t, os.SameFile(want, got), name)
		_ = f.Close()
	}
	for _, name := range []string{"bin/loop", "lib/pkg/agent/", "bin/rel/"} {
		f, err := OpenExecutable(root + "/" + name) // not filepath.Join: it drops the trailing slash
		require.Error(t, err, name)
		require.Nil(t, f, name)
	}
}

// The fallback gives openat2's verdict on every raw spelling of a path:
// "." and "/" after a file are ENOTDIR there, so they are here, also when a
// symlink's target carries them. Paths are concatenated, never
// filepath.Join'ed, which would clean these components away.
func TestENOSYSOpenExecutableMatchesOpenat2OnRawPaths(t *testing.T) {
	root := testhome.OwnedDir(t)
	require.NoError(t, os.MkdirAll(root+"/lib/pkg", 0o755))
	require.NoError(t, os.MkdirAll(root+"/bin", 0o755))
	require.NoError(t, os.WriteFile(root+"/lib/pkg/agent", []byte("#!/bin/sh\n"), 0o755))
	for link, target := range map[string]string{
		"dot": "../lib/pkg/agent/.", "slash": "../lib/pkg/agent/", "up": "../lib/pkg/agent/..",
		"ok": "../lib/pkg/agent", "dir": "../lib/pkg/.",
	} {
		require.NoError(t, os.Symlink(target, root+"/bin/"+link))
	}
	for _, name := range []string{
		"/lib/pkg/agent", "//lib//pkg//agent", "/lib/./pkg/./agent", "/lib/pkg/../pkg/agent",
		"/lib/pkg/agent/.", "/lib/pkg/agent/", "/lib/pkg/agent/..", "/lib/pkg/agent/./",
		"/lib/pkg/agent//", "/lib/pkg/.", "/lib/pkg/",
		"/bin/dot", "/bin/slash", "/bin/up", "/bin/ok", "/bin/dir", "/bin/ok/", "/bin/ok/.",
	} {
		p := root + name
		f, err := OpenExecutable(p)
		want := err == nil
		if f != nil {
			_ = f.Close()
		}
		t.Run(name, func(t *testing.T) {
			failOpenat2(t, unix.ENOSYS)
			f, err := OpenExecutable(p)
			if f != nil {
				_ = f.Close()
			}
			require.Equal(t, want, err == nil, "%s: openat2 accepted=%v, fallback err=%v", name, want, err)
		})
	}
	f, err := OpenExecutable(root + "/lib/pkg/agent/.")
	require.Error(t, err, "openat2 itself refuses a file followed by \".\"")
	require.Nil(t, f)
}

// The descriptor is kept only while a symlink-free walk from / still ends
// at its own inode; a file deleted under it has no such path.
func TestRootReachesRefusesADeletedFile(t *testing.T) {
	exe := writeExe(t, "exe", "#!/bin/sh\n")
	f, err := os.Open(exe)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	require.NoError(t, rootReaches(int(f.Fd())))
	require.NoError(t, os.Remove(exe))
	require.ErrorContains(t, rootReaches(int(f.Fd())), "no path from /")
}

func pathFD(t *testing.T, dir string) int {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

// The walk's and the child's opens refuse, without openat2, everything
// their RESOLVE_ flags refuse: a symlink, ".", "..", an empty or
// slash-bearing name, a mount crossing, and a flag set the fallback cannot
// keep.
func TestENOSYSOpenBeneathRefusesWhatItsFlagsRefuse(t *testing.T) {
	base := testhome.OwnedDir(t)
	require.NoError(t, os.Mkdir(filepath.Join(base, "sub"), 0o700))
	require.NoError(t, os.Symlink("sub", filepath.Join(base, "link")))
	require.NoError(t, os.Symlink("/nonexistent/safefs", filepath.Join(base, "dangling")))
	dir := pathFD(t, base)
	walkHow := unix.OpenHow{Flags: unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS}
	childHow := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV}

	failOpenat2(t, unix.ENOSYS)
	hows := []unix.OpenHow{walkHow, childHow}
	for i := range hows {
		how := &hows[i]
		fd, err := openBeneath(dir, "sub", how)
		require.NoError(t, err, "a plain directory on the same mount opens")
		_ = unix.Close(fd)
		for _, name := range []string{"link", "dangling", ".", "..", "", "sub/", "sub/.", "../" + filepath.Base(base)} {
			fd, err := openBeneath(dir, name, how)
			require.Error(t, err, "%q flags %#x", name, how.Resolve)
			require.Equal(t, -1, fd)
		}
	}

	root := pathFD(t, "/")
	fd, err := openBeneath(root, "proc", &childHow)
	require.ErrorIs(t, err, unix.EXDEV, "/proc is another mount")
	require.Equal(t, -1, fd)

	for _, resolve := range []uint64{
		unix.RESOLVE_BENEATH, // no NO_SYMLINKS
		unix.RESOLVE_NO_SYMLINKS,
		unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
		unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_IN_ROOT,
	} {
		fd, err := openBeneath(dir, "sub", &unix.OpenHow{Flags: walkHow.Flags, Resolve: resolve})
		require.ErrorContains(t, err, "cannot keep resolve flags", "%#x", resolve)
		require.Equal(t, -1, fd)
	}
}

// openat2 itself refuses the same mount crossing, so the fallback check is
// not stricter than the call it stands in for.
func TestOpenat2RefusesTheSameMountCrossing(t *testing.T) {
	root := pathFD(t, "/")
	fd, err := openBeneath(root, "proc", &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	require.ErrorIs(t, err, unix.EXDEV)
	require.Equal(t, -1, fd)
}
