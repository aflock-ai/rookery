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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// Names walked and stat'ed at a stop decide each mount before they look a
// name up on it (#24814): a chmod's target, a link's new name, the names an
// open is checked against, an inherited descriptor and a set-id helper's
// exec name. Each check runs against a FUSE mount nobody serves; any request
// this process sends it fails the test, and nothing lands on the mount
// before the mount table has called it kernel-served.

// fuseNameFixture mounts a testMount at <tmp>/mnt and returns it with a
// kernel-served file beside it.
func fuseNameFixture(t *testing.T) (m *testMount, kernelFile string) {
	t.Helper()
	parent := fuseFixture(t)
	kernelFile = filepath.Join(parent, "k")
	if err := os.WriteFile(kernelFile, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	mnt := filepath.Join(parent, "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	return mountFuse(t, mnt), kernelFile
}

// noLandingOn fails the test when a landing named the mount's directory.
func noLandingOn(t *testing.T, m *testMount, landed func() []string, what string) {
	t.Helper()
	if slices.Contains(landed(), filepath.Base(m.dir)) {
		t.Fatalf("%s landed on the FUSE mount at %s before deciding it", what, m.dir)
	}
}

func TestChmodTargetUnderAFUSEMountAsksNothing(t *testing.T) {
	m, _ := fuseNameFixture(t)
	landed := watchLandings(t)
	pid := os.Getpid()
	for _, path := range []string{filepath.Join(m.dir, "f"), m.dir + "/d/../f", m.dir} {
		for _, follow := range []bool{true, false} {
			what := fmt.Sprintf("chmodTarget(%q, follow %v)", path, follow)
			if m.within(t, what, func() bool { _, ok := chmodTarget(pid, unix.AT_FDCWD, path, false, follow); return ok }) {
				t.Fatalf("%s was placed: a name on a FUSE mount is not walked", what)
			}
		}
	}
	noLandingOn(t, m, landed, "chmodTarget")
	// A dirfd on the mount is decided from the descriptor's fdinfo before
	// anything opens it.
	fd := m.landOn(t)
	defer func() { _ = unix.Close(fd) }()
	for _, path := range []string{"f", ""} {
		what := fmt.Sprintf("chmodTarget(dirfd on the mount, %q)", path)
		if m.within(t, what, func() bool { _, ok := chmodTarget(pid, int32(fd), path, path == "", true); return ok }) { //nolint:gosec // G115: a descriptor
			t.Fatalf("%s was placed: a base on a FUSE mount is not walked", what)
		}
	}
}

// The checked chmod walk still places a name beside the mount, and one that
// crosses a kernel-served mount (/dev) on the way down and, by "..", up.
func TestChmodTargetBesideAFUSEMountIsPlaced(t *testing.T) {
	m, kernelFile := fuseNameFixture(t)
	pid := os.Getpid()
	var got string
	var ok bool
	m.within(t, "chmodTarget("+kernelFile+")", func() bool { got, ok = chmodTarget(pid, unix.AT_FDCWD, kernelFile, false, true); return ok })
	if !ok || got != kernelFile {
		t.Fatalf("chmodTarget(%q) = %q, %v; want it placed", kernelFile, got, ok)
	}
	if got, ok := chmodTarget(pid, unix.AT_FDCWD, "/dev/null", false, true); !ok || got != "/dev/null" {
		t.Fatalf("chmodTarget(/dev/null) = %q, %v: the walk must cross into a kernel-served mount", got, ok)
	}
	if got, ok := chmodTarget(pid, unix.AT_FDCWD, "/dev/../dev/null", false, true); !ok || got != "/dev/null" {
		t.Fatalf("chmodTarget(/dev/../dev/null) = %q, %v: \"..\" out of a kernel-served mount must be walked", got, ok)
	}
}

func TestLinkedRegularFileUnderAFUSEMountAsksNothing(t *testing.T) {
	m, kernelFile := fuseNameFixture(t)
	landed := watchLandings(t)
	pid := os.Getpid()
	for _, path := range []string{filepath.Join(m.dir, "f"), m.dir} {
		if m.within(t, "linkedRegularFile("+path+")", func() bool { return linkedRegularFile(pid, path) }) {
			t.Fatalf("linkedRegularFile(%s) = true: a name on a FUSE mount is undecided, never a write", path)
		}
	}
	noLandingOn(t, m, landed, "linkedRegularFile")
	if !linkedRegularFile(pid, kernelFile) {
		t.Fatalf("linkedRegularFile(%s) = false for a regular file beside the mount", kernelFile)
	}
}

// A parent the walk cannot finish for a reason other than absence (here a
// link loop) leaves the name's type unread: never a regular file.
func TestLinkedRegularFileUnderALinkLoopIsRefused(t *testing.T) {
	dir := realTempDir(t)
	loop := filepath.Join(dir, "loop")
	if err := os.Symlink("loop", loop); err != nil {
		t.Fatal(err)
	}
	if linkedRegularFile(os.Getpid(), filepath.Join(loop, "x")) {
		t.Fatalf("linkedRegularFile(%s/x) = true under a link loop", loop)
	}
}

// A walk through a procfs descriptor link decides the descriptor's mount
// from its fdinfo before it opens the link: opening it lands on the object
// (with auditing on, a request to a FUSE server).
func TestAWalkThroughADescriptorOfAFUSEMountLandsNowhere(t *testing.T) {
	m, _ := fuseNameFixture(t)
	fd := m.landOn(t)
	defer func() { _ = unix.Close(fd) }()
	landed := watchLandings(t)
	pid := os.Getpid()
	link := fmt.Sprintf("/proc/%d/fd/%d", pid, fd)
	if !m.within(t, "the walk of "+link+"/f", func() bool {
		_, w := resolveForTracee(pid, "", link+"/f")
		return w == walkUnnameable
	}) {
		t.Fatalf("the walk of %s/f was placed through a descriptor of a FUSE mount", link)
	}
	if got := landed(); slices.Contains(got, fmt.Sprint(fd)) {
		t.Fatalf("the walk landed on %s (landings %q) before it knew the descriptor was on a FUSE mount", link, got)
	}
}

// A build can bind another descriptor's fdinfo entry over the one beside a
// link (a pipe's entry over 7's, a FUSE file's): read through the bind, the
// entry names a kernel-served mount. The link must be refused before the walk
// lands on it, never decided from an entry off the fd directory's own mount.
//
// Making that bind needs a mount namespace, and no ring that gates main can
// make one: every mint worker sets apparmor_restrict_unprivileged_userns=1
// (jade/internal/fleet/pushbuildtracer.go), so unshare -Urm is refused there
// and a test that binds for real skips everywhere it would gate (#25315). The
// test stands in for the bind instead, at the one place the walk meets it:
// fdinfoEntryHook hands the walk, for descriptor 7's entry, a file on another
// mount (a temporary directory's) whose text forges a kernel-served mnt_id.
// That is what a bind gives the walk: an entry off procfs's mount whose
// content lies. The gap: the real bind, and the kernel's lookup crossing it,
// is not exercised on any gating ring.
func TestAWalkThroughADescriptorWithASubstitutedFdinfoLandsNowhere(t *testing.T) {
	parent := fuseFixture(t)
	backing := filepath.Join(parent, "backing")
	if err := os.WriteFile(backing, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	mnt := filepath.Join(parent, "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuseServing(t, mnt, backing)
	rootMount, ok := mountIDOfPath("/")
	if !ok {
		t.Fatal("no mount id for /")
	}
	forged := filepath.Join(realTempDir(t), "fdinfo-7")
	if err := os.WriteFile(forged, fmt.Appendf(nil, "pos:\t0\nflags:\t0100000\nmnt_id:\t%d\nino:\t1\n", rootMount), 0o600); err != nil {
		t.Fatal(err)
	}
	pid, _ := standInTracee(t, parent, `exec 7<"$1" && `+waitScript, filepath.Join(mnt, "f"))
	view, ok := traceeView(pid)
	if !ok {
		t.Fatalf("no view of the stand-in tracee %d", pid)
	}
	var substituted atomic.Int32
	fdinfoEntryHook = func(c string, fd int) int {
		if c != "7" {
			return fd
		}
		sub, err := unix.Open(forged, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fd
		}
		_ = unix.Close(fd)
		substituted.Add(1)
		return sub
	}
	t.Cleanup(func() { fdinfoEntryHook = nil })
	landed := watchLandings(t)
	link := fmt.Sprintf("/proc/%d/fd/7", pid)
	if !m.within(t, "the walk of "+link, func() bool {
		_, w := resolveForTracee(pid, view, link)
		return w == walkUnnameable
	}) {
		t.Fatalf("the walk of %s was placed through a substituted fdinfo entry", link)
	}
	if substituted.Load() == 0 {
		t.Fatalf("the walk of %s never read descriptor 7's fdinfo entry: the test proves nothing", link)
	}
	if got := landed(); slices.Contains(got, "7") {
		t.Fatalf("the walk landed on %s (landings %q) after reading a substituted fdinfo entry", link, got)
	}
}

// A link's new name whose parent is gone (a temporary directory removed
// between the linkat and the check), or whose parent is no directory, is
// gone as a vanished leaf is: kept, and the product walk finds nothing there.
// Any other parent failure (the link loop below) still refuses it.
func TestLinkedRegularFileUnderAVanishedParentIsKept(t *testing.T) {
	dir := realTempDir(t)
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("f"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{filepath.Join(dir, "gone", "x"), filepath.Join(dir, "gone", "deeper", "x"), filepath.Join(file, "x")} {
		if !linkedRegularFile(os.Getpid(), name) {
			t.Errorf("linkedRegularFile(%s) = false: a vanished parent is a vanished name, kept", name)
		}
	}
}

// openName checks a name that differs from the descriptor's against it by
// walking both. A name on a FUSE mount, or a descriptor that is, is not
// stat'ed: the open is recorded under the kernel's name, as any name that
// cannot be shown to be the file is.
func TestOpenNameCheckAgainstAFUSEMountAsksNothing(t *testing.T) {
	m, kernelFile := fuseNameFixture(t)
	landed := watchLandings(t)
	pid := os.Getpid()
	kfd, err := unix.Open(kernelFile, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(kfd) }()
	p := newDigestTestContext(t)
	named := filepath.Join(m.dir, "f")
	var got string
	m.within(t, "openName of "+named, func() bool {
		got = p.openName(pid, pendingOpen{path: named, dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, int64(kfd), fmt.Sprintf("/proc/%d/fd/%d", pid, kfd))
		return true
	})
	if got != kernelFile {
		t.Fatalf("openName = %q, want the descriptor's name %q", got, kernelFile)
	}
	noLandingOn(t, m, landed, "openName")
	// The descriptor on the mount: its link is decided before it is stat'ed.
	fd := m.landOn(t)
	defer func() { _ = unix.Close(fd) }()
	m.within(t, "openName of a descriptor on the mount", func() bool {
		got = p.openName(pid, pendingOpen{path: kernelFile, dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, int64(fd), fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
		return true
	})
	if got != m.dir {
		t.Fatalf("openName = %q, want the descriptor's name %q", got, m.dir)
	}
}

// The checked walk reads a procfs self as the tracee's, so /proc/self/maps
// reaches the file the tracee opened; the text still names the reader's
// maps, so the name kept is the pid-qualified one the walk resolved, never
// the alias (review round 2 on this change).
func TestOpenNameOfAProcSelfAliasIsThePidQualifiedName(t *testing.T) {
	pid, _ := standInTracee(t, realTempDir(t), `exec 3</proc/self/maps && `+waitScript)
	p := newDigestTestContext(t)
	got := p.openName(pid, pendingOpen{path: "/proc/self/maps", dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, 3, fmt.Sprintf("/proc/%d/fd/3", pid))
	if want := fmt.Sprintf("/proc/%d/maps", pid); got != want {
		t.Fatalf("openName(/proc/self/maps) = %q, want %q: the alias names the reader's maps", got, want)
	}
}

// An inherited descriptor on a FUSE mount is decided from its fdinfo and
// left in the files-inherited gap: it is not stat'ed, opened or hashed.
func TestInheritedReadOnAFUSEMountAsksNothing(t *testing.T) {
	parent := fuseFixture(t)
	backing := filepath.Join(parent, "backing")
	if err := os.WriteFile(backing, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	mnt := filepath.Join(parent, "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	m := mountFuseServing(t, mnt, backing)
	kernelFile := filepath.Join(parent, "k")
	if err := os.WriteFile(kernelFile, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	pid, _ := standInTracee(t, parent, `exec 3<"$1" 4<"$2" && `+waitScript, filepath.Join(mnt, "f"), kernelFile)
	p := newDigestTestContext(t)
	var seeded []inheritedRead
	m.within(t, "seedInheritedReads", func() bool {
		seeded = seedInheritedReads(pid, p.digestFileWithIdentity)
		return true
	})
	paths := make([]string, 0, len(seeded))
	for _, r := range seeded {
		paths = append(paths, r.path)
	}
	if slices.Contains(paths, filepath.Join(mnt, "f")) || !slices.Contains(paths, kernelFile) {
		t.Fatalf("seeded %q: want %s and not the FUSE file", paths, kernelFile)
	}
}

// A set-id helper's exec name is walked with its mounts decided.
func TestSetIDHelperExecNameOnAFUSEMountAsksNothing(t *testing.T) {
	m, _ := fuseNameFixture(t)
	p := newDigestTestContext(t)
	program := filepath.Join(m.dir, "newuidmap")
	var why string
	m.within(t, "the set-id plan of "+program, func() bool {
		why = p.fillSetIDBrokerPlan(&setIDBrokerPlan{path: "/usr/bin/newuidmap"}, os.Getpid(), program, 0, unix.Stat_t{})
		return true
	})
	if why == "" {
		t.Fatalf("a helper exec named on a FUSE mount was brokered")
	}
}
