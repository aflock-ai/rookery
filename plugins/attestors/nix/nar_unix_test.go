// jade:ring local

//go:build unix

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

package nix

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNARRefusesWhatNixRefuses(t *testing.T) {
	root := filepath.Join(t.TempDir(), "out")
	require.NoError(t, os.Mkdir(root, 0o755))
	require.NoError(t, syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644))
	_, _, err := narHash(root, narOptions{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported file type")

	_, _, err = narHash(filepath.Join(root, "missing"), narOptions{})
	require.Error(t, err)
}

// The size Stat reported is what is dumped: a file that holds more or fewer
// bytes when it is read is an error, an empty one included, and a failed
// final read is an error, not the end of the file.
func TestCopyContentsHoldsTheFileToItsStatSize(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) *os.File {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
		f, err := os.Open(p)
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	nw := &narWriter{w: io.Discard}

	require.NoError(t, nw.copyContents(write("exact", "12345"), "exact", 5))
	require.NoError(t, nw.copyContents(write("empty", ""), "empty", 0))

	err := nw.copyContents(write("grew", "1234567890"), "grew", 5)
	require.ErrorContains(t, err, "grew")
	err = nw.copyContents(write("grew-from-empty", "x"), "grew-from-empty", 0)
	require.ErrorContains(t, err, "grew", "a file that was empty at Stat and is not now")
	err = nw.copyContents(write("shrank", "123"), "shrank", 5)
	require.ErrorContains(t, err, "shrank")

	closed := write("closed", "")
	require.NoError(t, closed.Close())
	require.Error(t, nw.copyContents(closed, "closed", 0), "a failed final read is not an end of file")
}

// A directory is read through the descriptor it was opened with, so a name
// swapped for a link while the walk is under way is never followed.
func TestNARWalkFailsWhenADirectoryIsSwappedForALink(t *testing.T) {
	build := func(t *testing.T) (root, elsewhere string) {
		root = filepath.Join(t.TempDir(), "out")
		require.NoError(t, os.MkdirAll(filepath.Join(root, "sub"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, "sub", "f"), []byte("inside"), 0o644))
		elsewhere = filepath.Join(t.TempDir(), "elsewhere")
		require.NoError(t, os.MkdirAll(elsewhere, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(elsewhere, "f"), []byte("outside"), 0o644))
		return root, elsewhere
	}
	swap := func(t *testing.T, victim, elsewhere string) {
		require.NoError(t, os.Rename(victim, victim+".moved"))
		require.NoError(t, os.Symlink(elsewhere, victim))
	}

	t.Run("a child replaced between the listing and its open", func(t *testing.T) {
		root, elsewhere := build(t)
		opt := narOptions{afterList: func(dir string) {
			if dir == root {
				swap(t, filepath.Join(root, "sub"), elsewhere)
			}
		}}
		_, _, err := narHash(root, opt)
		require.ErrorContains(t, err, "changed while it was being read")
	})

	t.Run("the directory being walked replaced under its parent", func(t *testing.T) {
		root, elsewhere := build(t)
		opt := narOptions{afterList: func(dir string) {
			if dir == filepath.Join(root, "sub") {
				swap(t, dir, elsewhere)
			}
		}}
		_, _, err := narHash(root, opt)
		require.ErrorContains(t, err, "changed while it was being read")
	})

	t.Run("nothing swapped", func(t *testing.T) {
		root, _ := build(t)
		_, _, err := narHash(root, narOptions{afterList: func(string) {}})
		require.NoError(t, err)
	})
}

// A file swapped for a FIFO between its Lstat and its open must fail the walk, not block it: nobody
// writes to the FIFO, so an open that waits for a writer waits forever.
func TestNARWalkFailsFastWhenAFileIsSwappedForAFIFO(t *testing.T) {
	root := filepath.Join(t.TempDir(), "out")
	require.NoError(t, os.MkdirAll(root, 0o755))
	victim := filepath.Join(root, "f")
	require.NoError(t, os.WriteFile(victim, []byte("data"), 0o644))

	// The hook runs on the walking goroutine, so a failed swap is handed back, never raised from there.
	var swapErr error
	opt := narOptions{beforeOpen: func(path string) {
		if path != victim {
			return
		}
		if swapErr = os.Remove(victim); swapErr == nil {
			swapErr = syscall.Mkfifo(victim, 0o644)
		}
	}}
	done := make(chan error, 1)
	go func() {
		_, _, err := narHash(root, opt)
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, swapErr, "the file was not swapped for a FIFO")
		require.ErrorContains(t, err, "changed while it was being read")
	case <-time.After(5 * time.Second):
		// Free the stuck open so the goroutine does not outlive the test.
		w, _ := os.OpenFile(victim, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if w != nil {
			_ = w.Close()
		}
		t.Fatal("the walk blocked on a FIFO that replaced a regular file")
	}
}
