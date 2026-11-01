// jade:ring local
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
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// processIn starts a process whose cwd is dir and returns its pid. A test
// cannot stand in with its own pid: /proc/<pid>/cwd is the leader thread's
// cwd, which a chdir from the test's thread does not reach once any thread
// of the binary has unshared its fs state (5.15 cell, run 41294176791).
func processIn(t *testing.T, dir string) uint32 {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.Dir = dir
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return uint32(cmd.Process.Pid) //nolint:gosec // G115: a pid fits in u32
}

// relativeOpen is a relative openat event for name whose kernel identity is
// file's, from a task that has exited (no /proc entry, no cached cwd).
func relativeOpen(t *testing.T, file, name string, ppid uint32) *ebpf.OpenatEvent {
	t.Helper()
	var st unix.Stat_t
	require.NoError(t, unix.Stat(file, &st))
	return &ebpf.OpenatEvent{
		PID: 4000001, TGID: 4000001, PPID: ppid, NsTGID: 0,
		Dirfd: atFDCWD, Path: name,
		Ino: st.Ino, Dev: uint64(st.Dev), Mode: st.Mode, //nolint:unconvert // Dev is uint32 on some arches
	}
}

// The kernel-matrix 7.0 cell (#16473): a task that only forks (it never
// emits, so no cwd of its own is cached) has chdir'd away from the trace's
// root, and its children exit before the dispatcher reads their cwd. Their
// relative opens fell through to the trace root's cwd and were recorded
// under a name in the wrong directory, while the file they did open was
// recorded nowhere. A sibling forked by the same parent whose cwd was read
// is a candidate, taken only when the joined name is the very file the
// kernel opened (same device and inode).
func TestResolveCwdRelativeTakesASiblingsCwdWhenItNamesTheOpenedFile(t *testing.T) {
	work, root := t.TempDir(), t.TempDir()
	probe := filepath.Join(work, "probe.txt")
	require.NoError(t, os.WriteFile(probe, []byte("x\n"), 0o600))

	// The sibling's cwd is read from its live /proc entry.
	const silentParent = 4000000
	w := newWatchedSet(1, 0)
	w.add(4000002, silentParent, processIn(t, work))
	require.Equal(t, recordedPath(work), w.childCwd[silentParent], "the sibling's cwd was not kept for its parent")

	ev := relativeOpen(t, probe, "./probe.txt", silentParent)
	assert.Equal(t, recordedPath(probe), resolveCwdRelative(w, ev, recordedPath(root)))
}

// A candidate whose joined name is another file is refused, and so is the
// trace root when its join is another file: the open is left as the build
// named it rather than recorded under a name proven to be some other file.
func TestResolveCwdRelativeRefusesANameThatIsAnotherFile(t *testing.T) {
	work, other, root := t.TempDir(), t.TempDir(), t.TempDir()
	probe := filepath.Join(work, "probe.txt")
	require.NoError(t, os.WriteFile(probe, []byte("x\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(other, "probe.txt"), []byte("other\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "probe.txt"), []byte("root\n"), 0o600))

	const silentParent = 4000000
	w := newWatchedSet(1, 0)
	w.childCwd[silentParent] = recordedPath(other)

	ev := relativeOpen(t, probe, "./probe.txt", silentParent)
	assert.Equal(t, "./probe.txt", resolveCwdRelative(w, ev, recordedPath(root)))
}

// The trace root still resolves an open whose identity it matches.
func TestResolveCwdRelativeKeepsTheRootWhenItNamesTheOpenedFile(t *testing.T) {
	root := t.TempDir()
	probe := filepath.Join(root, "probe.txt")
	require.NoError(t, os.WriteFile(probe, []byte("x\n"), 0o600))

	w := newWatchedSet(1, 0)
	ev := relativeOpen(t, probe, "probe.txt", 4000000)
	assert.Equal(t, recordedPath(probe), resolveCwdRelative(w, ev, recordedPath(root)))
}

// In a nested pid namespace the event's ppid is kernel-global, and
// /proc/<ppid> in cilock's procfs is some other process or none. Its cwd
// must not resolve the open: here the global ppid is a live process whose
// cwd holds a same-named file that is not the one opened. Outside a nested
// namespace the same ppid is read, which proves the refusal is not vacuous.
func TestResolveCwdRelativeDoesNotReadAGlobalPpidInANestedNamespace(t *testing.T) {
	work, root := t.TempDir(), t.TempDir()
	probe := filepath.Join(work, "probe.txt")
	require.NoError(t, os.WriteFile(probe, []byte("x\n"), 0o600))
	decoy := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(decoy, "probe.txt"), []byte("decoy\n"), 0o600))
	ppid := processIn(t, decoy)
	decoyName := recordedPath(filepath.Join(decoy, "probe.txt"))

	w := newWatchedSet(1, 0)
	host := relativeOpen(t, probe, "probe.txt", ppid)
	require.Equal(t, decoyName, resolveCwdRelative(w, host, recordedPath(root)), "outside a nested namespace the ppid's cwd is read")

	nested := relativeOpen(t, probe, "probe.txt", ppid)
	// The task's number in cilock's namespace differs from its global tgid.
	nested.NsTGID = 7
	assert.NotEqual(t, decoyName, resolveCwdRelative(w, nested, recordedPath(root)), "a global ppid's /proc entry resolved the open")
}
