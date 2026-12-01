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
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

func writeExe(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(testhome.OwnedDir(t), name)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o755))
	return p
}

// openWithin fails the test if OpenExecutable blocks: a FIFO or device that
// stalls the open would hold the shim past the node's deadline.
func openWithin(t *testing.T, name string) (*os.File, error) {
	t.Helper()
	type res struct {
		f   *os.File
		err error
	}
	ch := make(chan res, 1)
	go func() { f, err := OpenExecutable(name); ch <- res{f, err} }()
	select {
	case r := <-ch:
		return r.f, r.err
	case <-time.After(2 * time.Second):
		t.Fatalf("OpenExecutable(%s) blocked", name)
		return nil, nil
	}
}

func TestOpenExecutableRefusesEverythingButAnExecutableRegularFile(t *testing.T) {
	dir := testhome.OwnedDir(t)
	fifo := filepath.Join(dir, "fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o755))
	t.Cleanup(func() { // release an open that blocked despite O_NONBLOCK
		if f, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil {
			_ = f.Close()
		}
	})
	fifoLink := filepath.Join(dir, "fifo-link")
	require.NoError(t, os.Symlink(fifo, fifoLink))
	sock := testhome.SocketPath(t, "sock")
	l, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	plain := filepath.Join(dir, "plain")
	require.NoError(t, os.WriteFile(plain, []byte("#!/bin/sh\n"), 0o644))
	exe := writeExe(t, "exe", "#!/bin/sh\n")
	held, err := os.Open(exe)
	require.NoError(t, err)
	t.Cleanup(func() { _ = held.Close() })
	magic := "/proc/self/fd/" + strconv.Itoa(int(held.Fd()))

	for name, p := range map[string]string{
		"fifo": fifo, "symlink to fifo": fifoLink, "socket": sock, "char device": "/dev/null",
		"directory": dir, "not executable": plain, "magic link": magic, "missing": filepath.Join(dir, "nope"),
	} {
		f, err := openWithin(t, p)
		require.Error(t, err, name)
		require.Nil(t, f, name)
	}
}

// A symlink is followed, as usr-merge /bin and npm bins need; what is read is
// the target, and a rename over the path after the open changes nothing.
func TestOpenExecutableReadsTheInodeItOpened(t *testing.T) {
	exe := writeExe(t, "real", "original")
	link := filepath.Join(filepath.Dir(exe), "link")
	require.NoError(t, os.Symlink(exe, link))
	f, err := openWithin(t, link)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()

	repl := exe + ".new"
	require.NoError(t, os.WriteFile(repl, []byte("replaced"), 0o755))
	require.NoError(t, os.Rename(repl, exe))
	b, err := io.ReadAll(f)
	require.NoError(t, err)
	require.Equal(t, "original", string(b))
}

// An in-place write, a rename aside and back, and a utimes reset of mtime
// each change the identity, because each moves ctime.
func TestIdentityMovesOnEveryChangeToTheInode(t *testing.T) {
	for name, change := range map[string]func(p string){
		"in-place write": func(p string) { require.NoError(t, os.WriteFile(p, []byte("evil"), 0o755)) },
		"rename aside and back": func(p string) {
			require.NoError(t, os.Rename(p, p+".aside"))
			require.NoError(t, os.Rename(p+".aside", p))
		},
		"mtime reset": func(p string) {
			fi, err := os.Stat(p)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, []byte("evil"), 0o755))
			require.NoError(t, os.Chtimes(p, fi.ModTime(), fi.ModTime()))
		},
	} {
		p := writeExe(t, "exe", "good")
		f, err := OpenExecutable(p)
		require.NoError(t, err)
		before, err := Stat(f)
		require.NoError(t, err)
		time.Sleep(20 * time.Millisecond) // past the filesystem's timestamp granularity
		change(p)
		after, err := Stat(f)
		require.NoError(t, err)
		require.NotEqual(t, before, after, name)
		require.NotEqual(t, before.Ctime, after.Ctime, name)
		_ = f.Close()
	}
}

const id = "0b6a3d1e-2f4c-4a5b-8c7d-9e0f1a2b3c4d"

func openWS(t *testing.T) (Dir, string) {
	t.Helper()
	ws := testhome.OwnedDir(t)
	d, err := OpenDir(ws)
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.Close() })
	return d, ws
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	require.NoError(t, err)
	return fi.Mode()
}

func TestMakeLaunchDirCreatesOwnerOnlyDirsAndRemoveDeletesIt(t *testing.T) {
	ws, root := openWS(t)
	for _, bad := range []string{"", ".", "..", "a/b", "../x"} {
		_, err := ws.MakeLaunchDir(bad)
		require.Error(t, err, "%q is not one path component", bad)
	}
	l, err := ws.MakeLaunchDir(id)
	require.NoError(t, err)
	for _, p := range []string{".cilock", ".cilock/launches", ".cilock/launches/" + id} {
		require.Equal(t, os.ModeDir|0o700, mode(t, filepath.Join(root, p)), p)
	}
	require.NoError(t, l.Remove())
	require.NoDirExists(t, filepath.Join(root, ".cilock/launches", id))
	require.DirExists(t, filepath.Join(root, ".cilock/launches"), "a shared parent is never removed")

	// An existing, sound .cilock/launches is reused.
	l, err = ws.MakeLaunchDir(id)
	require.NoError(t, err)
	require.NoError(t, l.Close())
	require.DirExists(t, filepath.Join(root, ".cilock/launches", id), "Close keeps the directory")
}

func TestMakeLaunchDirRefusesAPlantedPathAndLeavesIt(t *testing.T) {
	elsewhere := testhome.OwnedDir(t)
	for name, plant := range map[string]func(root string){
		".cilock symlink": func(r string) { require.NoError(t, os.Symlink(elsewhere, filepath.Join(r, ".cilock"))) },
		".cilock file":    func(r string) { require.NoError(t, os.WriteFile(filepath.Join(r, ".cilock"), nil, 0o600)) },
		".cilock world-writable": func(r string) {
			require.NoError(t, os.Mkdir(filepath.Join(r, ".cilock"), 0o700))
			require.NoError(t, os.Chmod(filepath.Join(r, ".cilock"), 0o777))
		},
		".cilock group-writable": func(r string) {
			require.NoError(t, os.Mkdir(filepath.Join(r, ".cilock"), 0o700))
			require.NoError(t, os.Chmod(filepath.Join(r, ".cilock"), 0o770))
		},
		"launches group-writable": func(r string) {
			require.NoError(t, os.MkdirAll(filepath.Join(r, ".cilock/launches"), 0o700))
			require.NoError(t, os.Chmod(filepath.Join(r, ".cilock/launches"), 0o770))
		},
		"launches symlink": func(r string) {
			require.NoError(t, os.Mkdir(filepath.Join(r, ".cilock"), 0o700))
			require.NoError(t, os.Symlink(elsewhere, filepath.Join(r, ".cilock/launches")))
		},
		"id pre-created": func(r string) {
			require.NoError(t, os.MkdirAll(filepath.Join(r, ".cilock/launches", id), 0o700))
		},
		"id symlink": func(r string) {
			require.NoError(t, os.MkdirAll(filepath.Join(r, ".cilock/launches"), 0o700))
			require.NoError(t, os.Symlink(elsewhere, filepath.Join(r, ".cilock/launches", id)))
		},
	} {
		ws, root := openWS(t)
		plant(root)
		before := snapshot(t, root)
		_, err := ws.MakeLaunchDir(id)
		require.Error(t, err, name)
		require.Equal(t, before, snapshot(t, root), "%s: a refused launch changes nothing", name)
		entries, err := os.ReadDir(elsewhere)
		require.NoError(t, err)
		require.Empty(t, entries, "%s: nothing is created through the plant", name)
	}
}

// The workspace roots the chain: another user who can write it can rename
// .cilock between its mkdir and its open, or move the agent's own 0755 src/
// onto .cilock, which the child check accepts. It is refused on its
// descriptor first; nothing is made, inside the substitute or anywhere.
func TestMakeLaunchDirRefusesAWorkspaceOthersCanWrite(t *testing.T) {
	for _, m := range []os.FileMode{0o775, 0o757, 0o777, 0o770, 0o722, 0o702, os.ModeSticky | 0o777} {
		ws, root := openWS(t)
		require.NoError(t, os.Mkdir(filepath.Join(root, "src"), 0o755))
		require.NoError(t, os.Rename(filepath.Join(root, "src"), filepath.Join(root, ".cilock")))
		require.NoError(t, os.Chmod(root, m))
		before := snapshot(t, root)
		_, err := ws.MakeLaunchDir(id)
		require.ErrorContains(t, err, "workspace", "%v", m)
		require.ErrorContains(t, err, "mode 0", "%v: the error names the mode", m)
		require.Equal(t, before, snapshot(t, root), "%v: nothing is made or chmod'ed", m)
	}
}

// Linux has no rmdir conditional on the inode, so Remove is one rmdir of the
// name. A same-uid swap gets its empty lookalike removed (plan D4); what
// Remove can never take is anything but an empty directory.
func TestRemoveIsOneRmdirOfTheName(t *testing.T) {
	for name, plant := range map[string]func(p string) error{
		"empty lookalike":   func(p string) error { return os.Mkdir(p, 0o700) },
		"file":              func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"symlink":           func(p string) error { return os.Symlink(os.TempDir(), p) },
		"dir with an entry": func(p string) error { return os.MkdirAll(filepath.Join(p, "x"), 0o700) },
	} {
		ws, root := openWS(t)
		l, err := ws.MakeLaunchDir(id)
		require.NoError(t, err)
		p := filepath.Join(root, ".cilock/launches", id)
		require.NoError(t, os.Rename(p, p+".moved"))
		require.NoError(t, plant(p))
		err = l.Remove()
		_, lerr := os.Lstat(p)
		require.DirExists(t, p+".moved", name)
		require.Equal(t, name == "empty lookalike", err == nil, "%s: only an empty directory is removed: %v", name, err)
		require.Equal(t, err == nil, os.IsNotExist(lerr), "%s: left in place unless removed", name)
	}
}

// snapshot lists every path under root with its mode.
func snapshot(t *testing.T, root string) map[string]os.FileMode {
	t.Helper()
	out := map[string]os.FileMode{}
	require.NoError(t, filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		out[p] = fi.Mode()
		return nil
	}))
	return out
}
