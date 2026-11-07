// jade:ring merge-queue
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

// #13623: the eBPF tracer named a rename's, unlink's or chmod's object from
// the user string, checked against the kernel's (dev, ino) by a stat made
// when the event was consumed. A tracee that swaps directories between the
// call and that stat gets the swapped name recorded. Here every mutation
// syscall the tracer hooks runs inside kNN_A with a relative name (or a
// dirfd), then kNN_A and kNN_B are exchanged, and the tracer does not
// consume a file-op event until every swap is done (ebpfFileOpConsumeHook).
// The record must name kNN_A, where the kernel acted. These need eBPF and
// root (skipped without).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

const (
	knameSwapEnv = "COMMANDRUN_TEST_KNAME_SWAP_DIR"
	knameDeepEnv = "COMMANDRUN_TEST_KNAME_DEEP_DIR"
	// knameGoneEnv: chmod of an unlinked file through /proc/self/fd.
	knameGoneEnv = "COMMANDRUN_TEST_KNAME_GONE_DIR"
	// knameMoveEnv, knameMoveChildEnv: chmods inside a mount that another
	// thread keeps moving, in a child with its own mount namespace.
	knameMoveEnv      = "COMMANDRUN_TEST_KNAME_MOVE_DIR"
	knameMoveChildEnv = "COMMANDRUN_TEST_KNAME_MOVE_CHILD_DIR"
	knameMoveN        = 20000
	// knameRootEnv, knameRootChildEnv: chmods while a sibling thread sharing
	// the fs_struct keeps changing the root with chroot.
	knameRootEnv      = "COMMANDRUN_TEST_KNAME_ROOT_DIR"
	knameRootChildEnv = "COMMANDRUN_TEST_KNAME_ROOT_CHILD_DIR"
	// knameAncestorEnv: renames inside a directory whose parent another thread
	// keeps exchanging with a sibling.
	knameAncestorEnv = "COMMANDRUN_TEST_KNAME_ANCESTOR_DIR"
	// knameShapeEnv: names the kernel resolves past the user string.
	knameShapeEnv = "COMMANDRUN_TEST_KNAME_SHAPE_DIR"
	// knameDeepLevels is past the walk's KNAME_DEPTH (64) steps.
	knameDeepLevels = 80
	knameDoneFile   = "tracee-done"
)

func init() {
	switch {
	case os.Getenv(knameSwapEnv) != "":
		os.Exit(knameSwapTracee(os.Getenv(knameSwapEnv)))
	case os.Getenv(knameDeepEnv) != "":
		os.Exit(knameDeepTracee(os.Getenv(knameDeepEnv)))
	case os.Getenv(knameGoneEnv) != "":
		os.Exit(knameGoneTracee(os.Getenv(knameGoneEnv)))
	case os.Getenv(knameMoveChildEnv) != "":
		os.Exit(knameMoveChild(os.Getenv(knameMoveChildEnv)))
	case os.Getenv(knameMoveEnv) != "":
		os.Exit(knameInNewNS(os.Getenv(knameMoveEnv), knameMoveChildEnv))
	case os.Getenv(knameRootChildEnv) != "":
		os.Exit(knameRootChild(os.Getenv(knameRootChildEnv)))
	case os.Getenv(knameRootEnv) != "":
		os.Exit(knameInNewNS(os.Getenv(knameRootEnv), knameRootChildEnv))
	case os.Getenv(knameAncestorEnv) != "":
		os.Exit(knameAncestorTracee(os.Getenv(knameAncestorEnv)))
	case os.Getenv(knameShapeEnv) != "":
		os.Exit(knameShapeTracee(os.Getenv(knameShapeEnv)))
	}
}

// knameOp is one mutation syscall. kind is what the trace records it as;
// renames go x -> y, rmdirs remove "sub", the rest act on "x".
type knameOp struct {
	name, kind string
	nr         uintptr
	amd64Only  bool
	args       func(a, b, sub uintptr) [4]uintptr
}

// The x86_64 legacy numbers are spelled out: x/sys/unix defines them only for
// amd64, and this file builds for every Linux.
var knameOps = []knameOp{
	{"unlinkat", "delete", unix.SYS_UNLINKAT, false, func(a, _, _ uintptr) [4]uintptr { return [4]uintptr{^uintptr(99), a, 0} }},
	{"unlinkat-rmdir", "rmdir", unix.SYS_UNLINKAT, false, func(_, _, s uintptr) [4]uintptr { return [4]uintptr{^uintptr(99), s, unix.AT_REMOVEDIR} }},
	{"unlinkat-dirfd", "delete-dirfd", unix.SYS_UNLINKAT, false, nil},
	{"renameat", "rename", unix.SYS_RENAMEAT, false, func(a, b, _ uintptr) [4]uintptr { return [4]uintptr{^uintptr(99), a, ^uintptr(99), b} }},
	{"renameat2", "rename", unix.SYS_RENAMEAT2, false, func(a, b, _ uintptr) [4]uintptr { return [4]uintptr{^uintptr(99), a, ^uintptr(99), b} }},
	{"fchmodat", "chmod", unix.SYS_FCHMODAT, false, func(a, _, _ uintptr) [4]uintptr { return [4]uintptr{^uintptr(99), a, 0o700} }},
	{"fchmodat2", "chmod", 452, false, func(a, _, _ uintptr) [4]uintptr { return [4]uintptr{^uintptr(99), a, 0o700, 0} }},
	{"unlink", "delete", 87, true, func(a, _, _ uintptr) [4]uintptr { return [4]uintptr{a} }},
	{"rmdir", "rmdir", 84, true, func(_, _, s uintptr) [4]uintptr { return [4]uintptr{s} }},
	{"rename", "rename", 82, true, func(a, b, _ uintptr) [4]uintptr { return [4]uintptr{a, b} }},
	{"chmod", "chmod", 90, true, func(a, _, _ uintptr) [4]uintptr { return [4]uintptr{a, 0o700} }},
}

func knameDir(root string, i int, side string) string {
	return filepath.Join(root, fmt.Sprintf("k%02d_%s", i, side))
}

// knameSwapTracee runs op i in kNN_A, then exchanges kNN_A and kNN_B, and
// writes the ops that succeeded ("ok") one per line.
func knameSwapTracee(root string) int {
	runtime.LockOSThread()
	x, _ := unix.BytePtrFromString("x")
	y, _ := unix.BytePtrFromString("y")
	sub, _ := unix.BytePtrFromString("sub")
	var ok []string
	for i, op := range knameOps {
		a := knameDir(root, i, "A")
		if op.amd64Only && runtime.GOARCH != "amd64" {
			continue
		}
		if err := unix.Chdir(a); err != nil {
			return 2
		}
		var e unix.Errno
		if op.args == nil { // unlinkat(dirfd of kNN_A, "x")
			fd, err := unix.Open(a, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return 3
			}
			_, _, e = unix.Syscall(unix.SYS_UNLINKAT, uintptr(fd), uintptr(unsafe.Pointer(x)), 0)
			_ = unix.Close(fd)
		} else {
			args := op.args(uintptr(unsafe.Pointer(x)), uintptr(unsafe.Pointer(y)), uintptr(unsafe.Pointer(sub)))
			_, _, e = unix.Syscall6(op.nr, args[0], args[1], args[2], args[3], 0, 0)
		}
		if err := unix.Chdir(root); err != nil {
			return 4
		}
		if err := unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, knameDir(root, i, "B"), unix.RENAME_EXCHANGE); err != nil {
			return 5
		}
		if e == 0 {
			ok = append(ok, fmt.Sprint(i))
		} else if !(op.name == "fchmodat2" && e == unix.ENOSYS) {
			return 100 + int(e)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "ok"), []byte(strings.Join(ok, "\n")), 0o600); err != nil {
		return 6
	}
	return knameDone(root)
}

func knameDone(root string) int {
	if err := os.WriteFile(filepath.Join(root, knameDoneFile), nil, 0o600); err != nil {
		return 7
	}
	return 0
}

// knameDeepTracee unlinks "x" at the bottom of knameDeepLevels directories.
func knameDeepTracee(root string) int {
	if err := unix.Chdir(filepath.Join(root, strings.Repeat("d/", knameDeepLevels))); err != nil {
		return 2
	}
	if err := unix.Unlinkat(unix.AT_FDCWD, "x", 0); err != nil {
		return 3
	}
	return knameDone(root)
}

// knameHoldConsumer stops the tracer from consuming any file-op event until
// the tracee says every swap is done, so every name check runs after them.
func knameHoldConsumer(t *testing.T, root string) {
	t.Helper()
	prev := ebpfFileOpConsumeHook
	ebpfFileOpConsumeHook = func() {
		for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(root, knameDoneFile)); err == nil {
				return
			}
		}
	}
	t.Cleanup(func() { ebpfFileOpConsumeHook = prev })
}

type knameRecs struct{ deletes, renames, chmods []string }

func knameRecorded(rc *CommandRun) knameRecs {
	var r knameRecs
	for i := range rc.Processes {
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, d := range fo.Deletes {
			r.deletes = append(r.deletes, d.Path)
		}
		for _, m := range fo.Renames {
			r.renames = append(r.renames, m.OldPath+" -> "+m.NewPath)
		}
		for _, c := range fo.PermChanges {
			r.chmods = append(r.chmods, c.Path)
		}
	}
	return r
}

func knameCount(list []string, want string) int {
	n := 0
	for _, s := range list {
		if s == want {
			n++
		}
	}
	return n
}

// Every hooked mutation syscall, with its directory swapped for another
// before the tracer looks: the record names the directory the kernel acted
// in, once, nothing names the one swapped in, and no name is left unproven.
func TestEBPFMutationNamesTheDirectoryTheKernelActedInAfterASwap(t *testing.T) {
	root := t.TempDir()
	for i, op := range knameOps {
		for _, side := range []string{"A", "B"} {
			d := knameDir(root, i, side)
			if err := os.MkdirAll(filepath.Join(d, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "x"), []byte(op.name+side), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	knameHoldConsumer(t, root)
	rc := ebpfRace(t, knameSwapEnv, root)
	okRaw, err := os.ReadFile(filepath.Join(root, "ok"))
	if err != nil {
		t.Fatal(err)
	}
	real, _ := filepath.EvalSymlinks(root)
	got := knameRecorded(rc)
	all := strings.Join(append(append(append([]string{}, got.deletes...), got.renames...), got.chmods...), "\n")
	ran := 0
	for _, s := range strings.Fields(string(okRaw)) {
		var i int
		if _, err := fmt.Sscan(s, &i); err != nil {
			t.Fatal(err)
		}
		ran++
		op, a := knameOps[i], knameDir(real, i, "A")
		var n int
		var want string
		switch op.kind {
		case "delete", "delete-dirfd":
			want = filepath.Join(a, "x")
			n = knameCount(got.deletes, want)
		case "rmdir":
			want = filepath.Join(a, "sub")
			n = knameCount(got.deletes, want)
		case "rename":
			want = filepath.Join(a, "x") + " -> " + filepath.Join(a, "y")
			n = knameCount(got.renames, want)
		case "chmod":
			want = filepath.Join(a, "x")
			n = knameCount(got.chmods, want)
		}
		if n != 1 {
			t.Errorf("%s: recorded %d times as %s %q, want once", op.name, n, op.kind, want)
		}
		if b := knameDir(real, i, "B"); strings.Contains(all, b+"/") {
			t.Errorf("%s: a record names %s, the directory swapped in after the call:\n%s", op.name, b, all)
		}
	}
	if ran < 7 {
		t.Fatalf("only %d mutation syscalls ran", ran)
	}
	d := rc.Summary.Diagnostics
	if d.EBPFNamesUnverified+d.EBPFNamesMismatched+d.EBPFNamesCheckedLate != 0 {
		t.Errorf("unverified=%d mismatched=%d checkedLate=%d: every name here is the kernel's",
			d.EBPFNamesUnverified, d.EBPFNamesMismatched, d.EBPFNamesCheckedLate)
	}
	if g, ok := pnrCoverageHas(rc, GapPathNameUnproven); ok {
		t.Errorf("path-name-unproven %+v for names the kernel walked", g)
	}
	t.Logf("%d mutation syscalls, records:\n%s", ran, all)
}

// A walk the kernel side cannot finish (here, deeper than its step bound) is
// never replaced by the user string or a later stat: the mutation is not
// recorded and the trace counts it unproven.
func TestEBPFMutationTooDeepToWalkIsUnprovenAndNotRecorded(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, strings.Repeat("d/", knameDeepLevels))
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rc := ebpfRace(t, knameDeepEnv, root)
	if _, err := os.Stat(filepath.Join(deep, "x")); !os.IsNotExist(err) {
		t.Fatalf("the tracee did not unlink x: %v", err)
	}
	if got := knameRecorded(rc); len(got.deletes) != 0 {
		t.Errorf("recorded %q for a name the kernel side could not walk", got.deletes)
	}
	if u := rc.Summary.Diagnostics.EBPFNamesUnverified; u != 1 {
		t.Errorf("unverified = %d, want 1", u)
	}
	if g, ok := pnrCoverageHas(rc, GapPathNameUnproven); !ok || g.Count != 1 {
		t.Errorf("path-name-unproven %+v (present %v), want a count of 1", g, ok)
	}
	if rc.Summary.Coverage.Complete {
		t.Error("a trace with an unproven name must not read as complete")
	}
}

// knameGoneTracee opens x, unlinks it, creates a new x, and chmods the
// unlinked file through /proc/self/fd: the kernel changes the deleted inode.
func knameGoneTracee(root string) int {
	x := filepath.Join(root, "x")
	fd, err := unix.Open(x, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 2
	}
	if err := unix.Unlink(x); err != nil {
		return 3
	}
	if err := os.WriteFile(x, []byte("new"), 0o600); err != nil {
		return 4
	}
	if err := unix.Fchmodat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), 0o700, 0); err != nil {
		return 5
	}
	return knameDone(root)
}

// An unlinked object has no name: its dentry still carries its old parent
// and component, and the path that reaches them now names another file. The
// chmod is counted unproven, never recorded under the reused name (review of
// #14141).
func TestEBPFMutationOfAnUnlinkedFileIsUnprovenAndNotRecorded(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "x"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc := ebpfRace(t, knameGoneEnv, root)
	got := knameRecorded(rc)
	if n := knameCount(got.chmods, filepath.Join(root, "x")); n != 0 {
		t.Errorf("the unlinked file's chmod was recorded %d time(s) as %s, which names the new file", n, filepath.Join(root, "x"))
	}
	if knameCount(got.deletes, filepath.Join(root, "x")) != 1 {
		t.Errorf("the unlink itself was not recorded: %q", got.deletes)
	}
	if u := rc.Summary.Diagnostics.EBPFNamesUnverified; u != 1 {
		t.Errorf("unverified = %d, want 1 (the chmod)", u)
	}
}

// knameInNewNS runs this binary again with childEnv=root in a new mount
// namespace, so every thread of the child shares the mounts it makes. A child
// that fails writes why to root/move, and the test skips.
func knameInNewNS(root, childEnv string) int {
	self, err := os.Executable()
	if err != nil {
		return 2
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), childEnv+"="+root)
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	out, err := cmd.CombinedOutput()
	if err != nil {
		_ = os.WriteFile(filepath.Join(root, "move"), append([]byte("skip: "+err.Error()+"\n"), out...), 0o600)
	}
	return knameDone(root)
}

// knameMoveChild binds one tree T at A and at B, binds src at A/old, and
// moves that mount between A/old and B/new while another thread chmods
// src's f through a descriptor of the mount's root. Every chmod changes f,
// which is only ever at A/old/f or B/new/f.
func knameMoveChild(root string) int {
	a, b, tree, src := filepath.Join(root, "A"), filepath.Join(root, "B"), filepath.Join(root, "T"), filepath.Join(root, "src")
	steps := []func() error{
		func() error { return unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, "") },
		func() error { return unix.Mount(tree, a, "", unix.MS_BIND, "") },
		func() error { return unix.Mount(tree, b, "", unix.MS_BIND, "") },
		func() error { return unix.Mount(src, filepath.Join(a, "old"), "", unix.MS_BIND, "") },
	}
	for _, s := range steps {
		if err := s(); err != nil {
			fmt.Println(err)
			return 2
		}
	}
	fd, err := unix.Open(filepath.Join(a, "old"), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 3
	}
	var stop atomic.Bool
	moved := make(chan int)
	go func() {
		runtime.LockOSThread()
		n := 0
		for from, to := filepath.Join(a, "old"), filepath.Join(b, "new"); !stop.Load(); from, to = to, from {
			if unix.Mount(from, to, "", unix.MS_MOVE, "") == nil {
				n++
			}
		}
		moved <- n
	}()
	for i := 0; i < knameMoveN; i++ {
		if err := unix.Fchmodat(fd, "f", uint32(0o600|i&0o100), 0); err != nil {
			return 4
		}
	}
	stop.Store(true)
	if n := <-moved; n == 0 {
		return 5
	}
	return 0
}

// A mount moved while the walk crosses it must not yield a name it never
// had: the walk reads a crossing's parent mount and mount point separately,
// and an old parent with a new mount point names A/new, where nothing was
// mounted. Every recorded chmod is A/old/f or B/new/f (review of #14141).
func TestEBPFMutationInAMovingMountNamesOnlyWhereItWas(t *testing.T) {
	root, rc := knameMoveRun(t)
	ok := map[string]bool{filepath.Join(root, "A", "old", "f"): true, filepath.Join(root, "B", "new", "f"): true}
	good, bad := 0, map[string]int{}
	for _, c := range knameRecorded(rc).chmods {
		if ok[c] {
			good++
		} else {
			bad[c]++
		}
	}
	if len(bad) != 0 {
		t.Errorf("chmods recorded under names f never had: %v", bad)
	}
	u := rc.Summary.Diagnostics.EBPFNamesUnverified
	if good == 0 || uint64(good)+u < knameMoveN {
		t.Errorf("%d recorded, %d unproven, of %d chmods", good, u, knameMoveN)
	}
	t.Logf("%d chmods recorded where f was, %d unproven (the walk raced a move)", good, u)
}

// knameMoveRun sets up and traces knameMoveChild.
func knameMoveRun(t *testing.T) (string, *CommandRun) {
	t.Helper()
	keepBuildPrivileged(t) // the build moves mounts: CAP_SYS_ADMIN
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"A", "B", "T/old", "T/new", "src"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "src", "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rc := ebpfRace(t, knameMoveEnv, root)
	if skip, err := os.ReadFile(filepath.Join(root, "move")); err == nil {
		t.Skipf("mount-move child did not run: %s", skip)
	}
	return root, rc
}

// A writer can stop between its updates to a mount's parent and its mount
// point, where every re-read agrees with the torn pair; only mount_lock's
// sequence shows the change in flight. A tracer that cannot read its address
// proves no name that crosses a mount: every chmod here is counted unproven
// and none is recorded (review round 2 of #14141).
func TestEBPFMountCrossingWithoutMountLockIsUnproven(t *testing.T) {
	prev := ebpf.KnameMountLockSymbol
	ebpf.KnameMountLockSymbol = "kname_no_such_symbol"
	t.Cleanup(func() { ebpf.KnameMountLockSymbol = prev })
	_, rc := knameMoveRun(t)
	if got := knameRecorded(rc).chmods; len(got) != 0 {
		t.Errorf("%d chmods recorded across a mount with no mount_lock to check: %q", len(got), got[:min(len(got), 3)])
	}
	if u := rc.Summary.Diagnostics.EBPFNamesUnverified; u != knameMoveN {
		t.Errorf("unverified = %d, want %d", u, knameMoveN)
	}
}

// knameRootChild binds srv/x at mnt/b, then one thread switches the shared
// root between "/" and mnt/b with chroot while another chmods srv/x/f through
// a descriptor on the original mount. With "/" as root the name is
// <root>/srv/x/f; with mnt/b as root that mount is outside it. A root read as
// mnt/b's dentry with the original mount stops the walk at x and names /f.
// Every other op is instead a rename of a and b through a descriptor on the
// bind: both its names are <root>/mnt/b/... under "/" and /... under mnt/b,
// so a rename whose two walks saw different roots has one of each.
func knameRootChild(root string) int {
	x, b := filepath.Join(root, "srv", "x"), filepath.Join(root, "mnt", "b")
	if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
		return 2
	}
	if err := unix.Mount(x, b, "", unix.MS_BIND, ""); err != nil {
		return 3
	}
	top, err1 := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	sub, err2 := unix.Open(b, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	dir, err3 := unix.Open(x, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err1 != nil || err2 != nil || err3 != nil {
		return 4
	}
	var stop atomic.Bool
	switched := make(chan int)
	go func() {
		runtime.LockOSThread()
		n := 0
		for !stop.Load() {
			for _, fd := range []int{sub, top} {
				if unix.Fchdir(fd) == nil && unix.Chroot(".") == nil {
					n++
				}
			}
		}
		switched <- n
	}()
	names := [2]string{"a", "b"}
	for i := 0; i < knameMoveN; i++ {
		var err error
		if i%2 == 0 {
			err = unix.Fchmodat(dir, "f", uint32(0o600|i&0o100), 0)
		} else {
			err = unix.Renameat(sub, names[i/2%2], sub, names[1-i/2%2])
		}
		if err != nil {
			return 5
		}
	}
	stop.Store(true)
	n := <-switched
	if unix.Fchdir(top) != nil || unix.Chroot(".") != nil || n == 0 {
		return 6
	}
	return 0
}

// A chroot by a thread sharing the fs_struct must not leave the walk a root
// pair that never existed: every recorded chmod is <root>/srv/x/f, never /f
// (review round 3 of #14141), and a rename's two walks share one root (round
// 4).
func TestEBPFMutationWhileTheRootChangesNamesOnlyAFullPath(t *testing.T) {
	keepBuildPrivileged(t) // the build changes its root: CAP_SYS_CHROOT
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"srv/x", "mnt/b"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f := filepath.Join(root, "srv", "x", "f")
	for _, p := range []string{f, filepath.Join(root, "srv", "x", "a")} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rc := ebpfRace(t, knameRootEnv, root)
	if skip, err := os.ReadFile(filepath.Join(root, "move")); err == nil {
		t.Skipf("chroot child did not run: %s", skip)
	}
	got := knameRecorded(rc)
	good, bad := 0, map[string]int{}
	for _, c := range got.chmods {
		if c == f {
			good++
		} else {
			bad[c]++
		}
	}
	// A rename's names are both under one root: <root>/mnt/b/x -> <root>/mnt/b/y
	// or /x -> /y, never one of each.
	viaB := filepath.Join(root, "mnt", "b")
	oneRoot := map[string]bool{
		viaB + "/a -> " + viaB + "/b": true, viaB + "/b -> " + viaB + "/a": true,
		"/a -> /b": true, "/b -> /a": true,
	}
	renames := 0
	for _, r := range got.renames {
		if oneRoot[r] {
			renames++
		} else {
			bad[r]++
		}
	}
	if len(bad) != 0 {
		t.Errorf("recorded under names that never existed under one root: %v", bad)
	}
	if renames == 0 {
		t.Errorf("no rename recorded of %d", knameMoveN/2)
	}
	t.Logf("%d renames recorded under one root", renames)
	u := rc.Summary.Diagnostics.EBPFNamesUnverified
	if good == 0 || uint64(good+renames)+u < knameMoveN {
		t.Errorf("%d chmods and %d renames recorded, %d unproven, of %d ops", good, renames, u, knameMoveN)
	}
	t.Logf("%d chmods recorded as %s, %d unproven (outside the root, or raced a chroot)", good, f, u)
}

// knameAncestorTracee renames x and y back and forth in A/sub through a
// descriptor of sub, while another thread exchanges A and B: sub's parent
// changes name between, and during, the rename's two walks.
func knameAncestorTracee(root string) int {
	sub, err := unix.Open(filepath.Join(root, "A", "sub"), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 2
	}
	a, b := filepath.Join(root, "A"), filepath.Join(root, "B")
	var stop atomic.Bool
	swapped := make(chan int)
	go func() {
		runtime.LockOSThread()
		n := 0
		for !stop.Load() {
			if unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE) == nil {
				n++
			}
		}
		swapped <- n
	}()
	names := [2]string{"x", "y"}
	for i := 0; i < knameMoveN; i++ {
		if err := unix.Renameat(sub, names[i%2], sub, names[1-i%2]); err != nil {
			return 3
		}
	}
	stop.Store(true)
	if <-swapped == 0 {
		return 4
	}
	return knameDone(root)
}

// Both names of a rename inside one directory share that directory's name:
// <root>/A/sub/x -> <root>/A/sub/y or the same under B, never one of each,
// however the directory's parent is renamed between and during the two
// walks (review round 5 of #14141).
func TestEBPFRenameWhileAnAncestorMovesNamesOneDirectory(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"A/sub", "B/sub"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "A", "sub", "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rc := ebpfRace(t, knameAncestorEnv, root)
	good, bad := 0, map[string]int{}
	for _, r := range knameRecorded(rc).renames {
		parts := strings.SplitN(r, " -> ", 2)
		if len(parts) != 2 {
			bad[r]++
			continue
		}
		if filepath.Dir(parts[0]) == filepath.Dir(parts[1]) {
			if strings.HasPrefix(parts[0], filepath.Join(root, "A", "sub")+"/") || strings.HasPrefix(parts[0], filepath.Join(root, "B", "sub")+"/") {
				good++
			}
			continue // the A/B exchanges themselves
		}
		bad[r]++
	}
	if len(bad) != 0 {
		t.Errorf("renames recorded with each name in a different directory: %v", bad)
	}
	if good == 0 {
		t.Errorf("no rename of x/y recorded of %d", knameMoveN)
	}
	t.Logf("%d renames of x/y recorded in one directory, %d unproven", good, rc.Summary.Diagnostics.EBPFNamesUnverified)
}

// knameShapeTracee makes three calls whose object is not the user string's
// last component: chmod of a symlink (the kernel changes its target), an
// unlink through a directory link and "..", and, in its own mount namespace,
// chmod of a bind mount's root (the dentry is the source tree's root; the
// name is the mount point). "mount" holds why when it cannot unshare.
func knameShapeTracee(root string) int {
	work := filepath.Join(root, "work")
	if err := unix.Fchmodat(unix.AT_FDCWD, filepath.Join(work, "link"), 0o700, 0); err != nil {
		return 2
	}
	if err := unix.Unlinkat(unix.AT_FDCWD, filepath.Join(work, "dlink")+"/../f", 0); err != nil {
		return 3
	}
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the namespace dies with the thread
		errc <- func() error {
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				return err
			}
			if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
				return err
			}
			if err := unix.Mount(filepath.Join(root, "src", "tree"), filepath.Join(work, "view"), "", unix.MS_BIND, ""); err != nil {
				return err
			}
			return unix.Fchmodat(unix.AT_FDCWD, filepath.Join(work, "view"), 0o750, 0)
		}()
	}()
	mount := "ok"
	if err := <-errc; err != nil {
		mount = "skip: " + err.Error()
	}
	if err := os.WriteFile(filepath.Join(root, "mount"), []byte(mount), 0o600); err != nil {
		return 4
	}
	return knameDone(root)
}

// The kernel's name is the object it acted on, wherever the user string
// pointed: a symlink's target, the directory ".." left after a link, a bind
// mount's mount point (a walk that crosses mounts).
func TestEBPFMutationNamesFollowTheKernelsWalk(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work, other := filepath.Join(root, "work"), filepath.Join(root, "other")
	for _, d := range []string{filepath.Join(work, "view"), filepath.Join(other, "sub"), filepath.Join(root, "src", "tree")} {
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
	rc := ebpfRace(t, knameShapeEnv, root)
	got := knameRecorded(rc)
	if n := knameCount(got.chmods, filepath.Join(work, "real")); n != 1 {
		t.Errorf("chmod of link: %d chmods of its target in %q", n, got.chmods)
	}
	if n := knameCount(got.deletes, filepath.Join(other, "f")); n != 1 {
		t.Errorf("unlink of dlink/../f: %d deletes of %s in %q", n, filepath.Join(other, "f"), got.deletes)
	}
	mount, err := os.ReadFile(filepath.Join(root, "mount"))
	if err != nil {
		t.Fatal(err)
	}
	if string(mount) != "ok" {
		t.Logf("bind-mount case not run: %s", mount)
	} else if n := knameCount(got.chmods, filepath.Join(work, "view")); n != 1 {
		t.Errorf("chmod of a bind mount's root: %d chmods of its mount point in %q", n, got.chmods)
	}
	if u := rc.Summary.Diagnostics.EBPFNamesUnverified; u != 0 {
		t.Errorf("unverified = %d", u)
	}
}
