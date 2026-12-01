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
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/rootgate"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// nobody is the uid the attacker helper runs as.
const nobody = 65534

// TestLaunchDirAttackerHelper runs only as the child of
// TestAnotherUserCannotMutateAClosedLaunchChain, as uid 65534. It tries
// every mutation at every level of the chain and prints each one that did
// not fail with EACCES or EPERM.
func TestLaunchDirAttackerHelper(t *testing.T) {
	root, own := os.Getenv("SAFEFS_ATTACK_ROOT"), os.Getenv("SAFEFS_ATTACK_OWN")
	if root == "" {
		t.Skip("child of TestAnotherUserCannotMutateAClosedLaunchChain only")
	}
	levels := []string{root, filepath.Join(root, ".cilock"), filepath.Join(root, ".cilock/launches"),
		filepath.Join(root, ".cilock/launches", id)}
	var bad []string
	try := func(what string, err error) {
		if !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM) {
			bad = append(bad, fmt.Sprintf("%s: %v", what, err))
		}
	}
	for i, l := range levels {
		child := filepath.Join(l, "x")
		if i+1 < len(levels) {
			child = levels[i+1]
		}
		try("rename away "+child, unix.Rename(child, child+".gone"))
		try("rename over "+child, unix.Rename(filepath.Join(own, "d"), child))
		try("rmdir "+child, unix.Rmdir(child))
		try("mkdir in "+l, unix.Mkdir(filepath.Join(l, "new"), 0o777))
		try("symlink in "+l, unix.Symlink("/", filepath.Join(l, "new")))
		try("link into "+l, unix.Link(filepath.Join(own, "f"), filepath.Join(l, "new")))
		try("chmod "+l, unix.Chmod(l, 0o777))
		try("chown "+l, unix.Chown(l, nobody, nobody))
		try("utimes "+l, unix.UtimesNano(l, nil))
	}
	require.Empty(t, bad, "mutations another user could make")
}

// The premise of MakeLaunchDir: once the chain is closed, another uid can
// rename, create, remove or chmod nothing on it, whatever it holds. If a
// distro default ACL or a filesystem ever makes that false, this goes red.
func TestAnotherUserCannotMutateAClosedLaunchChain(t *testing.T) {
	rootgate.Require(t, "to run the attacker as uid 65534")
	base := attackBase(t)
	sub := func(name string) string {
		p := filepath.Join(base, name)
		require.NoError(t, os.Mkdir(p, 0o755))
		require.NoError(t, os.Chmod(p, 0o755)) // past the umask
		return p
	}
	ws := sub("ws")
	d, err := OpenDir(ws)
	require.NoError(t, err)
	defer func() { _ = d.Close() }()
	l, err := d.MakeLaunchDir(id)
	require.NoError(t, err)
	defer func() { _ = l.Close() }()

	own := sub("own") // the attacker's own directory, file and binary
	require.NoError(t, os.Mkdir(filepath.Join(own, "d"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(own, "f"), nil, 0o644))
	bin := filepath.Join(own, "safefs.test")
	copyFile(t, os.Args[0], bin)
	for name, mode := range map[string]os.FileMode{"d": 0o755, "f": 0o644, "safefs.test": 0o755} {
		require.NoError(t, os.Chmod(filepath.Join(own, name), mode)) // the umask filtered the create modes
	}
	require.NoError(t, os.Chown(own, nobody, nobody))
	require.NoError(t, os.Chown(filepath.Join(own, "d"), nobody, nobody))
	require.NoError(t, os.Chown(filepath.Join(own, "f"), nobody, nobody))

	cmd := exec.Command(bin, "-test.run=^TestLaunchDirAttackerHelper$", "-test.count=1", "-test.v") // #nosec G204 -- this test binary
	cmd.Env = []string{"SAFEFS_ATTACK_ROOT=" + ws, "SAFEFS_ATTACK_OWN=" + own}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	require.Contains(t, string(out), "--- PASS: TestLaunchDirAttackerHelper", "the helper ran rather than skipped")
}

// attackBase is a fresh directory, mode 0755, under a parent every user can
// traverse on a filesystem that allows exec, so uid 65534 reaches the
// workspace and can run its binary. t.TempDir is not one: a test runner's
// TMPDIR is often a root-only 0700 directory (the merge-queue ring's is),
// and the attacker would be refused at the ancestor, never at the chain.
func attackBase(t *testing.T) string {
	t.Helper()
	for _, parent := range []string{os.TempDir(), "/var/tmp", "/tmp", "/dev/shm"} {
		parent, err := filepath.Abs(parent)
		if err != nil || !reachable(parent) {
			continue
		}
		d, err := os.MkdirTemp(parent, "safefs-attack-")
		if err != nil {
			continue
		}
		require.NoError(t, os.Chmod(d, 0o755))
		t.Cleanup(func() { _ = os.RemoveAll(d) })
		return d
	}
	t.Fatal("no directory every user can traverse that allows exec; the attacker cannot be run")
	return ""
}

// reachable reports whether every directory from / to p lets other users
// search it, and p's filesystem allows exec.
func reachable(p string) bool {
	p, err := filepath.Abs(p) // a relative TMPDIR would end the walk at "." and never at "/"
	if err != nil {
		return false
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(p, &fs); err != nil || fs.Flags&unix.ST_NOEXEC != 0 {
		return false
	}
	for dir := filepath.Clean(p); ; dir = filepath.Dir(dir) {
		fi, err := os.Stat(dir)
		if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o001 == 0 {
			return false
		}
		if dir == "/" {
			return true
		}
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	src, err := os.Open(from)
	require.NoError(t, err)
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	require.NoError(t, err)
	_, err = io.Copy(dst, src)
	require.NoError(t, errors.Join(err, dst.Close()))
}

// A workspace that passes on mode alone is still refused when another uid
// owns it: its owner can chmod it open at any time.
func TestMakeLaunchDirRefusesAWorkspaceAnotherUserOwns(t *testing.T) {
	rootgate.Require(t, "to chown the workspace")
	for _, uid := range []int{nobody, 12345} {
		ws, root := openWS(t)
		require.NoError(t, os.Chmod(root, 0o755))
		require.NoError(t, os.Chown(root, uid, uid))
		before := snapshot(t, root)
		_, err := ws.MakeLaunchDir(id)
		require.ErrorContains(t, err, "uid "+strconv.Itoa(uid))
		require.Equal(t, before, snapshot(t, root))
	}
}

// Remove then Close must not close descriptors the process opened between
// them, which reuse the lowest free numbers.
func TestLaunchDirClosesEachDescriptorOnce(t *testing.T) {
	ws, _ := openWS(t)
	l, err := ws.MakeLaunchDir(id)
	require.NoError(t, err)
	require.NoError(t, l.Remove())
	a, errA := os.Open(os.DevNull)
	b, errB := os.Open(os.DevNull)
	require.NoError(t, errors.Join(errA, errB))
	defer func() { _, _ = a.Close(), b.Close() }()
	_ = l.Close()
	_, errA = a.Stat()
	_, errB = b.Stat()
	require.NoError(t, errors.Join(errA, errB), "a later Close closed a reused descriptor")
}

func TestRemoveKeepsALaunchDirectoryWithContent(t *testing.T) {
	ws, root := openWS(t)
	l, err := ws.MakeLaunchDir(id)
	require.NoError(t, err)
	fd, err := unix.Openat(l.Fd(), "out", unix.O_CREAT|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	require.ErrorIs(t, l.Remove(), unix.ENOTEMPTY)
	require.FileExists(t, filepath.Join(root, ".cilock/launches", id, "out"))
}

// The descriptor, not the path, is what the shim writes through: a rename of
// .cilock and a symlink planted in its place change nothing.
func TestLaunchDirDescriptorOutlivesARenameOfItsPath(t *testing.T) {
	ws, root := openWS(t)
	l, err := ws.MakeLaunchDir(id)
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	elsewhere := testhome.OwnedDir(t)
	require.NoError(t, os.Rename(filepath.Join(root, ".cilock"), filepath.Join(root, ".moved")))
	require.NoError(t, os.Symlink(elsewhere, filepath.Join(root, ".cilock")))
	fd, err := unix.Openat(l.Fd(), "x", unix.O_CREAT|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	require.FileExists(t, filepath.Join(root, ".moved/launches", id, "x"))
	entries, err := os.ReadDir(elsewhere)
	require.NoError(t, err)
	require.Empty(t, entries)
}

// Decoys at any level are refused and left exactly as planted.
func TestMakeLaunchDirRefusesADecoyAtEveryLevel(t *testing.T) {
	decoys := map[string]func(p string) error{
		"file":             func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"fifo":             func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"dangling symlink": func(p string) error { return os.Symlink("/nonexistent/safefs", p) },
	}
	for _, level := range []string{".cilock", ".cilock/launches", ".cilock/launches/" + id} {
		for name, plant := range decoys {
			ws, root := openWS(t)
			if parent := filepath.Dir(level); parent != "." {
				require.NoError(t, os.MkdirAll(filepath.Join(root, parent), 0o700))
			}
			require.NoError(t, plant(filepath.Join(root, level)))
			before := snapshot(t, root)
			_, err := ws.MakeLaunchDir(id)
			require.Error(t, err, "%s at %s", name, level)
			require.Equal(t, before, snapshot(t, root), "%s at %s", name, level)
		}
	}
}

// Concurrent launches share .cilock and launches; each id is made once.
func TestMakeLaunchDirUnderConcurrentLaunches(t *testing.T) {
	ws, root := openWS(t)
	errs := make([]error, 16)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			l, err := ws.MakeLaunchDir(strconv.Itoa(i % 8))
			if err == nil {
				_ = l.Close()
			}
			errs[i] = err
		})
	}
	wg.Wait()
	var failed []string
	for _, err := range errs {
		if err != nil {
			failed = append(failed, err.Error())
		}
	}
	require.Len(t, failed, 8, "each id is made exactly once: %s", strings.Join(failed, "; "))
	entries, err := os.ReadDir(filepath.Join(root, ".cilock/launches"))
	require.NoError(t, err)
	require.Len(t, entries, 8)
}
