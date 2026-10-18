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

// #13337 (Adobe F25), eBPF half: `cd src/main && mv a b` reaches userspace
// after mv has exited, so /proc/<pid>/cwd is gone and the rename stayed
// relative ("a" -> "b"). With the kernel's dentry identity (#13423) the
// directory the kernel acted in is known by (dev, ino), so a candidate base
// is accepted only when the joined path's parent IS that directory: no base
// is ever guessed.

package commandrun

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// budget is a fresh per-event search budget.
func budget() *int { b := findDirByIdentLimit; return &b }

func dirIdent(t *testing.T, dir string) (uint32, uint64) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	dev := uint64(st.Dev) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
	return uint32(unix.Major(dev)<<20 | unix.Minor(dev)), st.Ino
}

func TestRelativeFileOpPathIsPlacedOnlyByTheKernelsDirectory(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "src", "main")
	decoy := filepath.Join(root, "decoy", "src", "main")
	for _, d := range []string{sub, decoy} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "b.java"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dev, ino := dirIdent(t, sub)

	// The process cd'd into src/main and renamed onto b.java. Its own cwd
	// cache is stale (the shell's, taken before the cd); the right base is
	// the root's cwd plus nothing, or src/main itself. The decoy base also
	// holds a src/main/b.java, in another directory.
	bases := []string{filepath.Join(root, "decoy"), root, sub}
	if got, want := placeRelativeByIdent("b.java", dev, ino, "b.java", bases, budget()), filepath.Join(sub, "b.java"); got != want {
		t.Errorf("b.java placed at %q, want %q", got, want)
	}
	if got, want := placeRelativeByIdent("src/main/b.java", dev, ino, "b.java", bases, budget()), filepath.Join(sub, "b.java"); got != want {
		t.Errorf("src/main/b.java placed at %q, want %q (the decoy base must not win)", got, want)
	}
	// No base reaches the kernel's directory: not placed.
	if got := placeRelativeByIdent("b.java", dev, ino, "b.java", []string{filepath.Join(root, "decoy")}, budget()); got != "" {
		t.Errorf("placed at %q with no base reaching the kernel's directory; want unplaced", got)
	}
	// An absolute path is not this function's business.
	if got := placeRelativeByIdent(filepath.Join(sub, "b.java"), dev, ino, "b.java", bases, budget()); got != "" {
		t.Errorf("absolute path re-placed as %q", got)
	}
}

// The F25 shape exactly: the shell's cached cwd predates its `cd src/main`,
// and mv exited before its own could be read, so no candidate base IS the
// directory. The kernel's directory is then found by identity under the
// trace's bases, never guessed.
func TestRelativeFileOpPathIsFoundUnderTheBasesByIdentity(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "src", "main")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "b.java"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dev, ino := dirIdent(t, sub)
	if got, want := placeRelativeByIdent("b.java", dev, ino, "b.java", []string{root}, budget()), filepath.Join(sub, "b.java"); got != want {
		t.Errorf("b.java placed at %q, want %q", got, want)
	}
	// The name must still be the kernel's.
	if got := placeRelativeByIdent("other.java", dev, ino, "b.java", []string{root}, budget()); got != "" {
		t.Errorf("a path whose last component is not the kernel's was placed at %q", got)
	}
}

// Review of #13511: with two bind-mounted views of one tree, a search under
// either base finds the kernel's directory, at two different paths. The
// fallback iterated a map, so identical inputs signed either path at random.
// Bases are tried in order: the first base that reaches the directory wins,
// every time. The bind mount is made in a mount namespace private to this
// test's locked thread; it skips where that is not allowed.
func TestRelativeFileOpPathThroughAliasedBasesIsDeterministic(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tree, view := filepath.Join(root, "tree"), filepath.Join(root, "view")
	sub := filepath.Join(tree, "src", "main")
	for _, d := range []string{sub, view} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sub, "b.java"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dev, ino := dirIdent(t, sub)
	errc := make(chan error, 1)
	var start, isolated func()
	start = func() { go isolated() }
	isolated = func() {
		// Never unlocked: the thread's private mount namespace dies with it.
		// Never the thread-group leader, which Go cannot end: parked in the
		// private namespace, it would change what /proc/<pid>/root shows
		// every later test.
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			start()
			return
		}
		errc <- func() error {
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				return fmt.Errorf("skip: unshare: %w", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
				return fmt.Errorf("skip: make mounts private: %w", err)
			}
			if err := unix.Mount(tree, view, "", unix.MS_BIND, ""); err != nil {
				return fmt.Errorf("skip: bind mount: %w", err)
			}
			for _, order := range [][]string{{view, tree}, {tree, view}} {
				want := filepath.Join(order[0], "src", "main", "b.java")
				for i := 0; i < 32; i++ {
					if got := placeRelativeByIdent("b.java", dev, ino, "b.java", order, budget()); got != want {
						return fmt.Errorf("bases %v: run %d placed %q, want %q (the first base in order)", order, i, got, want)
					}
				}
			}
			return nil
		}()
	}
	start()
	if err := <-errc; err != nil {
		if s := err.Error(); len(s) > 5 && s[:5] == "skip:" {
			t.Skip(s)
		}
		t.Fatal(err)
	}
}

// Review of #13511: the identity search read every entry of a directory
// and queued every child before checking its limit, once per base and per
// rename endpoint. One budget now covers the event, and it is spent per
// entry read: a directory wider than the budget is read only that far.
func TestFindDirByIdentSpendsOneBoundedBudget(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 600; i++ {
		if err := os.Mkdir(filepath.Join(root, fmt.Sprintf("d%03d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(root, "d599", "deep")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	dev, ino := dirIdent(t, target)
	b := 300
	if got := findDirByIdent(root, dev, ino, &b); got != "" {
		t.Errorf("found %q with a budget smaller than the directory; the search read past its budget", got)
	}
	if b != 0 {
		t.Errorf("budget left = %d, want exactly 0: entries read must be charged, and never beyond it", b)
	}
	// The second endpoint of the same event finds nothing left to spend.
	if got := placeRelativeByIdent("deep", dev, ino, "deep", []string{root}, &b); got != "" {
		t.Errorf("a spent budget still searched and placed %q", got)
	}
	// A whole budget does find it.
	if got := findDirByIdent(root, dev, ino, budget()); got != target {
		t.Errorf("findDirByIdent with a full budget = %q, want %q", got, target)
	}
}

// Review round 3 on #13510: between the search's Lstat and its open, the
// tracee can put a FIFO where the directory was, and a plain open of a FIFO
// blocks until a writer comes, stopping event consumption. The search opens
// only a directory, refusing anything else without blocking.
func TestSearchDirOpenRefusesAFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no mkfifo here: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() {
		_, err := openSearchDir(fifo)
		done <- err
		_, err = openSearchDir(link)
		done <- err
	}()
	for _, what := range []string{"a FIFO", "a symlink to a directory"} {
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("openSearchDir opened %s", what)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("openSearchDir blocked on %s", what)
		}
	}
	f, err := openSearchDir(dir)
	if err != nil {
		t.Fatalf("a real directory: %v", err)
	}
	_ = f.Close()
}

// Review round 4 on #13510: the identity search queued children in the
// filesystem's enumeration order, so with two bind-mounted views of the
// kernel's directory under one base, that order picked the signed path. It
// walks children in name order: v1 before v2, every time. The mounts are made
// in a private mount namespace on a locked thread that is not the leader.
func TestFindDirByIdentPicksAliasesInNameOrder(t *testing.T) {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tree, root := filepath.Join(d, "tree"), filepath.Join(d, "root")
	sub := filepath.Join(tree, "src", "main")
	for _, p := range []string{sub, root} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dev, ino := dirIdent(t, sub)
	errc := make(chan error, 1)
	var start, isolated func()
	start = func() { go isolated() }
	isolated = func() {
		runtime.LockOSThread() // never unlocked: the namespace dies with the thread
		if unix.Gettid() == unix.Getpid() {
			start()
			return
		}
		errc <- func() error {
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				return fmt.Errorf("skip: unshare: %w", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
				return fmt.Errorf("skip: make mounts private: %w", err)
			}
			// A tmpfs lists its newest entry first, so creating v1 then v2
			// makes enumeration order disagree with name order.
			if err := unix.Mount("tmpfs", root, "tmpfs", 0, ""); err != nil {
				return fmt.Errorf("skip: tmpfs: %w", err)
			}
			for _, v := range []string{"v1", "v2"} {
				if err := os.Mkdir(filepath.Join(root, v), 0o755); err != nil {
					return err
				}
				if err := unix.Mount(tree, filepath.Join(root, v), "", unix.MS_BIND, ""); err != nil {
					return fmt.Errorf("skip: bind mount: %w", err)
				}
			}
			want := filepath.Join(root, "v1", "src", "main")
			for i := 0; i < 32; i++ {
				if got := findDirByIdent(root, dev, ino, budget()); got != want {
					return fmt.Errorf("run %d found %q, want %q (name order)", i, got, want)
				}
			}
			return nil
		}()
	}
	start()
	if err := <-errc; err != nil {
		if s := err.Error(); len(s) > 5 && s[:5] == "skip:" {
			t.Skip(s)
		}
		t.Fatal(err)
	}
}

// Review round 7 on #13510: the event carries no dirfd, and the dispatcher
// joined every relative path with the process's cwd. A rename of an absolute
// source to "b" through a destination descriptor for /out, from a process in
// /work, became /work/b, failed the identity check, and was reported as a
// race. The cwd join is kept only when it is the kernel's directory; here it
// is not, so the path is placed by identity (under the bases) or left
// unplaced: unverified, never a race.
func TestDirfdRelativeRenameIsNotPlacedAgainstTheCwd(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work, out := filepath.Join(root, "work"), filepath.Join(root, "out")
	for _, d := range []string{work, out} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(out, "b"), nil, 0o600); err != nil { // after the rename
		t.Fatal(err)
	}
	srcDev, srcIno := dirIdent(t, root)
	outDev, outIno := dirIdent(t, out)
	cwd := func(_ int, p string) string { return filepath.Join(work, p) }
	for _, tc := range []struct {
		name    string
		rootCwd string
		want    string // "" when it must stay unplaced
	}{
		{"no base reaches out: unplaced", "", ""},
		{"a base above out: placed by identity", root, filepath.Join(out, "b")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_RENAMEAT,
				Path: filepath.Join(root, "a"), Path2: "b", IdentOK: true,
				Ident: ebpf.PathIdent{OldDirDev: srcDev, OldDirIno: srcIno, OldName: "a", NewDirDev: outDev, NewDirIno: outIno, NewName: "b"}}
			placeFileOpPaths(ev, nil, tc.rootCwd, cwd)
			if ev.Path2 == filepath.Join(work, "b") {
				t.Fatalf("destination placed against the cwd as %q; the kernel renamed into %s", ev.Path2, out)
			}
			if tc.want != "" && ev.Path2 != tc.want {
				t.Errorf("destination = %q, want %q", ev.Path2, tc.want)
			}
			p := newEBPFPctx()
			recordEBPFFileOp(p, ev)
			if p.ebpfNamesMismatched != 0 {
				t.Errorf("reported as %d race(s); nothing contradicted the kernel", p.ebpfNamesMismatched)
			}
		})
	}
}

// Review round 8 on #13510, two kernel-path cases the user-space check
// misread as races: a relative chmod through a symlink (placement compared
// "link" with the kernel's "real" and left it unplaced), and an unlink whose
// parent has ".." after a symlink (the check stat'ed the lexical parent).
func TestEBPFPathCheckFollowsTheKernelsWalk(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work, other := filepath.Join(root, "work"), filepath.Join(root, "other")
	for _, d := range []string{work, filepath.Join(other, "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(work, "real"), filepath.Join(other, "f")} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("real", filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, "sub"), filepath.Join(work, "dlink")); err != nil {
		t.Fatal(err)
	}
	cwd := func(_ int, p string) string { return filepath.Join(work, p) }
	t.Run("relative chmod through a symlink", func(t *testing.T) {
		dev, ino := dirIdent(t, work)
		ev := &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_FCHMODAT, Path: "link", Mode: 0o600,
			IdentOK: true, Ident: ebpf.PathIdent{OldDirDev: dev, OldDirIno: ino, OldName: "real"}}
		placeFileOpPaths(ev, nil, "", cwd)
		p := newEBPFPctx()
		recordEBPFFileOp(p, ev)
		fo := p.processes[7].FileOps
		if p.ebpfNamesMismatched != 0 || fo == nil || len(fo.PermChanges) != 1 || fo.PermChanges[0].Path != filepath.Join(work, "real") {
			t.Errorf("races=%d unverified=%d fileops=%+v, want one chmod of %s", p.ebpfNamesMismatched, p.ebpfNamesUnverified, fo, filepath.Join(work, "real"))
		}
	})
	t.Run("unlink with .. after a symlink", func(t *testing.T) {
		dev, ino := dirIdent(t, other)
		ev := &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_UNLINKAT, Path: filepath.Join(work, "dlink") + "/../f",
			IdentOK: true, Ident: ebpf.PathIdent{OldDirDev: dev, OldDirIno: ino, OldName: "f"}}
		p := newEBPFPctx()
		recordEBPFFileOp(p, ev)
		fo := p.processes[7].FileOps
		if p.ebpfNamesMismatched != 0 || fo == nil || len(fo.Deletes) != 1 || fo.Deletes[0].Path != filepath.Join(other, "f") {
			t.Errorf("races=%d unverified=%d fileops=%+v, want one delete of %s", p.ebpfNamesMismatched, p.ebpfNamesUnverified, fo, filepath.Join(other, "f"))
		}
	})
}

// Review round 9 on #13510: chmod of a bind-mount root reports the mounted
// tree's dentry (/src/tree), not the mount point's (/work/view), so the check
// called a valid chmod a race. A mount root is unverified, never a race.
// The bind mount is made in a private namespace on a locked non-leader thread.
func TestEBPFChmodOfAMountRootIsUnverifiedNotARace(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src, view := filepath.Join(root, "src", "tree"), filepath.Join(root, "work", "view")
	for _, d := range []string{src, view} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dev, ino := dirIdent(t, filepath.Dir(src))
	errc := make(chan error, 1)
	var start, isolated func()
	start = func() { go isolated() }
	isolated = func() {
		runtime.LockOSThread() // never unlocked: the namespace dies with the thread
		if unix.Gettid() == unix.Getpid() {
			start()
			return
		}
		errc <- func() error {
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				return fmt.Errorf("skip: unshare: %w", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
				return fmt.Errorf("skip: make mounts private: %w", err)
			}
			if err := unix.Mount(src, view, "", unix.MS_BIND, ""); err != nil {
				return fmt.Errorf("skip: bind mount: %w", err)
			}
			p := newEBPFPctx()
			recordEBPFFileOp(p, &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_FCHMODAT, Path: view, Mode: 0o755,
				IdentOK: true, Ident: ebpf.PathIdent{OldDirDev: dev, OldDirIno: ino, OldName: "tree"}})
			if p.ebpfNamesMismatched != 0 || p.ebpfNamesUnverified != 1 {
				return fmt.Errorf("races=%d unverified=%d, want 0 and 1", p.ebpfNamesMismatched, p.ebpfNamesUnverified)
			}
			return nil
		}()
	}
	start()
	if err := <-errc; err != nil {
		if s := err.Error(); len(s) > 5 && s[:5] == "skip:" {
			t.Skip(s)
		}
		t.Fatal(err)
	}
}
