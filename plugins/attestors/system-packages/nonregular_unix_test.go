// jade:ring local

// Copyright 2026 The Witness Contributors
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

//go:build unix

package systempackages

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// withinDeadline runs f and fails the test if it has not returned in 10 seconds. A reader blocked opening a FIFO is
// released afterwards by opening the FIFO read-write (which never blocks on Linux), so the test leaks no goroutine.
func withinDeadline(t *testing.T, fifo string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		if w, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil { //nolint:gosec // G304: the test's own FIFO
			_ = w.Close()
		}
		<-done
		t.Fatalf("reading %s blocked", fifo)
	}
}

// A build that replaces the package database with a FIFO gets no post-command database read, and the read
// returns at once instead of blocking until a writer appears (#25892).
func TestPostCommandReadRefusesAFIFOWithoutBlocking(t *testing.T) {
	a, statusPath := debianAttestor(t, dashStatus)
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.NotNil(t, a.Database)
	require.NoError(t, os.Remove(statusPath))
	require.NoError(t, syscall.Mkfifo(statusPath, 0o644))

	var err error
	withinDeadline(t, statusPath, func() { err = a.Finalize(nil) })
	require.NoError(t, err)
	require.NotNil(t, a.PostCommand)
	require.Nil(t, a.PostCommand.Database)
	require.False(t, boundBeforeAndAfter(a))
}

// readSteady, which both reads go through, accepts a regular file (also behind a symlink: the handle's stat is the
// identity) and refuses every other file type without blocking: a FIFO, a directory, a character device.
func TestReadSteadyRefusesEveryNonRegularFileWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "status")
	require.NoError(t, os.WriteFile(regular, []byte(dashStatus), 0o644))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(regular, link))
	fifo := filepath.Join(dir, "fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))

	for _, ok := range []string{regular, link} {
		b, _, read := readSteady(ok)
		require.True(t, read, ok)
		require.Equal(t, dashStatus, string(b))
	}
	for _, bad := range []string{fifo, dir, os.DevNull, filepath.Join(dir, "missing")} {
		var read bool
		withinDeadline(t, fifo, func() { _, _, read = readSteady(bad) })
		require.False(t, read, bad)
	}
}

// An os-release that is a FIFO fails the pre-command read instead of hanging it.
func TestOSReleaseFIFODoesNotBlock(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "os-release")
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))
	var err error
	withinDeadline(t, fifo, func() { _, err = readOSRelease(fifo) })
	require.Error(t, err)
}
