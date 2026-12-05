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

package ebpf

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// The write watch on a live kernel (#24600): each way a write can follow the
// hash moves the armed file's count, a read with no writer does not, and the
// counts read after Close are the ones the hooks kept. The MAP_SHARED case is
// the one the mtime check cannot see: the page was dirtied before the arm, so
// a later store moves no timestamp. Needs root; skips without, or fails under
// CILOCK_EBPF_REQUIRE_PRIVILEGED. The kernel matrix runs it.
func TestWriteWatchCountsEveryWriteAfterTheArm(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if !c.watchCapable {
		t.Skipf("the write watch does not run on this kernel (hooks %v, misses unmeasurable %v)", c.watchHooks, c.watchUnmeasurable)
	}
	dir := t.TempDir()
	content := bytes.Repeat([]byte("a"), 4096)
	file := func(name string) (string, unix.Stat_t) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		if err := unix.Stat(p, &st); err != nil {
			t.Fatal(err)
		}
		return p, st
	}
	arm := func(st unix.Stat_t) uint64 {
		n, armed, err := c.ArmWriteWatch(uint64(st.Dev), st.Ino) //nolint:unconvert // Stat_t.Dev widths differ by GOARCH
		if err != nil || !armed {
			t.Fatalf("arm: armed %v, err %v", armed, err)
		}
		return n
	}
	readOnce := func(p string) {
		b, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(b, content) {
			t.Fatalf("read %s: %v", p, err)
		}
	}

	type watched struct {
		name    string
		st      unix.Stat_t
		at      uint64
		written bool
	}
	all := make([]watched, 0, 5)

	// A read with no writer anywhere: no count.
	p, st := file("quiet")
	all = append(all, watched{"read only", st, arm(st), false})
	readOnce(p)

	// A writer that opens after the arm and puts the same bytes back.
	p, st = file("rewrite")
	all = append(all, watched{"rewritten after the arm", st, arm(st), true})
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}

	// truncate(2) by path, then the bytes written back.
	p, st = file("truncate")
	all = append(all, watched{"truncated by path", st, arm(st), true})
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}

	// A writer opened before the arm that writes and closes after it, with no
	// later open or truncate of the file: only its __fput can count it.
	p, st = file("released")
	wf, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	all = append(all, watched{"written by a descriptor opened before the arm", st, arm(st), true})
	if _, err := wf.WriteAt(content, 0); err != nil {
		t.Fatal(err)
	}
	if err := wf.Close(); err != nil {
		t.Fatal(err)
	}

	// A shared writable mapping dirtied before the arm, stored through after
	// it, and still mapped when the build opens the file to read.
	p, st = file("mapped")
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, err := unix.Mmap(int(f.Fd()), 0, len(content), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil { // the mapping keeps the write access
		t.Fatal(err)
	}
	m[0] = 'a' // dirty the page: later stores raise no fault and move no mtime
	all = append(all, watched{"stored through a dirty shared mapping", st, arm(st), true})
	m[0] = 'b'
	if _, err := os.ReadFile(p); err != nil { // the build reads b
		t.Fatal(err)
	}
	m[0] = 'a' // and a is put back
	// Still mapped through the snapshot: only the open witness can count this
	// writer, never its __fput.
	defer func() { _ = unix.Munmap(m) }()

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if ok, why := c.WriteWatchHealth(); !ok {
		t.Skipf("a watch hook skipped a run on this host, so no count is vouched for: %s", why)
	}
	for _, w := range all {
		n, ok := c.WriteWatchCount(uint64(w.st.Dev), w.st.Ino) //nolint:unconvert // Stat_t.Dev widths differ by GOARCH
		if !ok {
			t.Errorf("%s: no count after Close", w.name)
			continue
		}
		if moved := n != w.at; moved != w.written {
			t.Errorf("%s: count %d at the arm, %d at the end: moved %v, want %v", w.name, w.at, n, moved, w.written)
		}
	}
}
