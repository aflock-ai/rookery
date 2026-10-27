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

// #13423: the ptrace tracer read a path out of the tracee's memory at syscall
// entry and recorded it as a fact, while the kernel read the same memory again.
// A second thread of the tracee can rewrite the bytes in between, so the record
// named a file the kernel never touched. These tests race exactly that, 1500
// operations a run, and require the record to be right every time or to say it
// could not be. Each has a control with the verification off, which must lose
// the race, so the tests are known to be able to fail.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	pnrOpenEnv   = "COMMANDRUN_TEST_PNR_OPEN_DIR"
	pnrCwdEnv    = "COMMANDRUN_TEST_PNR_CWD_DIR"
	pnrRenameEnv = "COMMANDRUN_TEST_PNR_RENAME_DIR"
	pnrFailEnv   = "COMMANDRUN_TEST_PNR_FAILING_RENAME_DIR"
	pnrUnlinkEnv = "COMMANDRUN_TEST_PNR_UNLINK_DIR"
	// pnrDirMoveEnv: directory renames and rmdirs, no race.
	pnrDirMoveEnv = "COMMANDRUN_TEST_PNR_DIR_MOVE_DIR"
	pnrN          = 1500
)

// pnrFlip is not inlined so the store is a real store the other thread's
// syscall can race with.
//
//go:noinline
func pnrFlip(p *byte, v byte) { *p = v }

func init() {
	switch {
	case os.Getenv(pnrOpenEnv) != "":
		os.Exit(pnrOpenTracee(os.Getenv(pnrOpenEnv)))
	case os.Getenv(pnrCwdEnv) != "":
		os.Exit(pnrCwdTracee(os.Getenv(pnrCwdEnv)))
	case os.Getenv(pnrRenameEnv) != "":
		os.Exit(pnrRenameTracee(os.Getenv(pnrRenameEnv)))
	case os.Getenv(pnrFailEnv) != "":
		os.Exit(pnrFailingRenameTracee(os.Getenv(pnrFailEnv)))
	case os.Getenv(pnrUnlinkEnv) != "":
		os.Exit(pnrUnlinkTracee(os.Getenv(pnrUnlinkEnv)))
	case os.Getenv(pnrDirMoveEnv) != "":
		os.Exit(pnrDirMoveTracee(os.Getenv(pnrDirMoveEnv)))
	}
}

// pnrFlipper runs a thread that alternates buf[idx] between A and B while *on.
func pnrFlipper(buf []byte, idx *atomic.Int64, stop *atomic.Bool) {
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		close(ready)
		for !stop.Load() {
			i := int(idx.Load())
			if i == 0 {
				continue
			}
			pnrFlip(&buf[i], 'A')
			pnrFlip(&buf[i], 'B')
		}
	}()
	<-ready
}

// pnrOpenTracee opens dir/pNNNN_A while a sibling thread flips the last byte,
// and writes which file each open really returned.
func pnrOpenTracee(dir string) int {
	buf := make([]byte, 256)
	var idx atomic.Int64
	var stop atomic.Bool
	pnrFlipper(buf, &idx, &stop)
	got := make([]byte, 0, pnrN)
	for i := 0; i < pnrN; i++ {
		prefix := fmt.Sprintf("%s/p%04d_", dir, i)
		copy(buf, prefix+"A\x00")
		idx.Store(int64(len(prefix)))
		fd, _, e := unix.Syscall6(unix.SYS_OPENAT, ^uintptr(99), uintptr(unsafe.Pointer(&buf[0])), unix.O_RDONLY|unix.O_CLOEXEC, 0, 0, 0)
		idx.Store(0)
		if e != 0 {
			return 100 + int(e)
		}
		link := make([]byte, 256)
		ln, err := unix.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd), link)
		if err != nil || ln < 1 {
			return 4
		}
		got = append(got, link[ln-1])
		_ = unix.Close(int(fd))
	}
	stop.Store(true)
	if err := os.WriteFile(filepath.Join(dir, "actual"), got, 0o600); err != nil {
		return 5
	}
	return 0
}

// pnrCwdTracee opens the relative name fNNNN while a sibling thread flips the
// working directory (one fs_struct for both threads) between dir/A and dir/B.
func pnrCwdTracee(dir string) int {
	if err := unix.Chdir(filepath.Join(dir, "A")); err != nil {
		return 6
	}
	var stop atomic.Bool
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		close(ready)
		for !stop.Load() {
			_ = unix.Chdir(filepath.Join(dir, "A"))
			_ = unix.Chdir(filepath.Join(dir, "B"))
		}
	}()
	<-ready
	got := make([]byte, 0, pnrN)
	for i := 0; i < pnrN; i++ {
		x := []byte(fmt.Sprintf("f%04d\x00", i))
		fd, _, e := unix.Syscall6(unix.SYS_OPENAT, ^uintptr(99), uintptr(unsafe.Pointer(&x[0])), unix.O_RDONLY|unix.O_CLOEXEC, 0, 0, 0)
		if e != 0 {
			return 100 + int(e)
		}
		link := make([]byte, 256)
		ln, err := unix.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd), link)
		if err != nil || ln < 7 {
			return 4
		}
		got = append(got, link[ln-7]) // .../A/f0001 or .../B/f0001
		_ = unix.Close(int(fd))
	}
	stop.Store(true)
	if err := os.WriteFile(filepath.Join(dir, "actual"), got, 0o600); err != nil {
		return 5
	}
	return 0
}

// pnrRenameTracee renames src_NNNN to dst_NNNN_A while a sibling thread flips
// the byte that decides A or B. renameat2 is the form the ptrace tracer decodes.
func pnrRenameTracee(dir string) int {
	oldb := make([]byte, 256)
	newb := make([]byte, 256)
	var idx atomic.Int64
	var stop atomic.Bool
	pnrFlipper(newb, &idx, &stop)
	for i := 0; i < pnrN; i++ {
		copy(oldb, fmt.Sprintf("%s/src_%04d\x00", dir, i))
		prefix := fmt.Sprintf("%s/dst_%04d_", dir, i)
		copy(newb, prefix+"A\x00")
		idx.Store(int64(len(prefix)))
		_, _, e := unix.Syscall6(unix.SYS_RENAMEAT2, ^uintptr(99), uintptr(unsafe.Pointer(&oldb[0])),
			^uintptr(99), uintptr(unsafe.Pointer(&newb[0])), 0, 0)
		idx.Store(0)
		if e != 0 {
			return 100 + int(e)
		}
	}
	stop.Store(true)
	return 0
}

// pnrUnlinkTracee unlinks dir/uNNNN_A while a sibling thread flips the last
// byte, so some calls delete uNNNN_B instead. Both files exist beforehand.
func pnrUnlinkTracee(dir string) int {
	buf := make([]byte, 256)
	var idx atomic.Int64
	var stop atomic.Bool
	pnrFlipper(buf, &idx, &stop)
	for i := 0; i < pnrN; i++ {
		prefix := fmt.Sprintf("%s/u%04d_", dir, i)
		copy(buf, prefix+"A\x00")
		idx.Store(int64(len(prefix)))
		_, _, e := unix.Syscall(unix.SYS_UNLINKAT, ^uintptr(99), uintptr(unsafe.Pointer(&buf[0])), 0)
		idx.Store(0)
		if e != 0 {
			return 100 + int(e)
		}
	}
	stop.Store(true)
	return 0
}

// pnrFailingRenameTracee renames a file that is not there. It must fail.
func pnrFailingRenameTracee(dir string) int {
	o := []byte(dir + "/nope\x00")
	n := []byte(dir + "/nowhere\x00")
	_, _, e := unix.Syscall6(unix.SYS_RENAMEAT2, ^uintptr(99), uintptr(unsafe.Pointer(&o[0])),
		^uintptr(99), uintptr(unsafe.Pointer(&n[0])), 0, 0)
	if e != unix.ENOENT {
		return 7
	}
	return 0
}

func pnrSetup(t *testing.T, envVar, dir string) *CommandRun {
	t.Helper()
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, traceModeNamePtrace)
	t.Setenv(EnvVarFanotify, "off")
	t.Setenv("GORACE", "exitcode=0 halt_on_error=0")
	t.Setenv(envVar, dir)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := runAutoTraced(t, dir, []string{self})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	return rc
}

func pnrRecordedOpens(rc *CommandRun) map[string]bool {
	out := map[string]bool{}
	for i := range rc.Processes {
		for p := range rc.Processes[i].OpenedFiles {
			out[p] = true
		}
	}
	return out
}

// pnrUnnamedAreCounted: an open the tracer could not name is allowed (a
// sibling sharing the descriptor table churned it, see openName), but only
// said out loud: each one is in the unproven count, never silently missing.
func pnrUnnamedAreCounted(t *testing.T, unnamed int, rc *CommandRun) {
	t.Helper()
	if unnamed == 0 {
		return
	}
	if n := rc.Summary.Diagnostics.PtraceNamesUnproven; uint64(unnamed) > n { //nolint:gosec // a count
		t.Fatalf("%d of %d opens were recorded under no name, and only %d were counted unproven", unnamed, pnrN, n)
	}
	t.Logf("%d of %d opens unnamed, counted unproven", unnamed, pnrN)
}

func pnrCoverageHas(rc *CommandRun, kind string) (TraceGap, bool) {
	if rc.Summary == nil || rc.Summary.Coverage == nil {
		return TraceGap{}, false
	}
	for _, g := range rc.Summary.Coverage.Gaps {
		if g.Kind == kind {
			return g, true
		}
	}
	return TraceGap{}, false
}

// pnrOpenRace returns the opens recorded under the other file's name (wrong)
// and those recorded under neither (unnamed: allowed only as many as the
// trace counted unproven).
func pnrOpenRace(t *testing.T) (wrong, unnamed int, rc *CommandRun) {
	t.Helper()
	dir := t.TempDir()
	for i := 0; i < pnrN; i++ {
		for _, s := range []string{"A", "B"} {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("p%04d_%s", i, s)), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	rc = pnrSetup(t, pnrOpenEnv, dir)
	actual, err := os.ReadFile(filepath.Join(dir, "actual"))
	if err != nil || len(actual) != pnrN {
		t.Fatalf("the tracee reported %d opens (%v), want %d", len(actual), err, pnrN)
	}
	real, _ := filepath.EvalSymlinks(dir)
	rec := pnrRecordedOpens(rc)
	for i := 0; i < pnrN; i++ {
		got, other := string(actual[i]), "A"
		if got == "A" {
			other = "B"
		}
		if rec[filepath.Join(real, fmt.Sprintf("p%04d_%s", i, other))] {
			wrong++
		} else if !rec[filepath.Join(real, fmt.Sprintf("p%04d_%s", i, got))] {
			unnamed++
		}
	}
	return wrong, unnamed, rc
}

func TestPtraceOpenNamesTheFileTheKernelOpenedNotTheStringItRead(t *testing.T) {
	wrong, unnamed, rc := pnrOpenRace(t)
	if wrong != 0 {
		t.Fatalf("%d of %d racing opens were recorded under a name that is not the file the tracee got", wrong, pnrN)
	}
	pnrUnnamedAreCounted(t, unnamed, rc)
	g, ok := pnrCoverageHas(rc, GapPathNameRace)
	if !ok || g.Count == 0 {
		t.Fatalf("the name race was corrected but not reported: coverage gaps %+v", rc.Summary.Coverage.Gaps)
	}
	if rc.Summary.Coverage.Complete {
		t.Error("a trace in which a name race was attempted must not read as complete")
	}
}

func TestPtraceOpenRaceControlWithoutVerificationLosesIt(t *testing.T) {
	prev := ptraceVerifyNames
	ptraceVerifyNames = false
	t.Cleanup(func() { ptraceVerifyNames = prev })
	wrong, _, _ := pnrOpenRace(t)
	if wrong == 0 {
		t.Fatalf("0 of %d racing opens were mis-recorded with verification off: this test cannot fail", pnrN)
	}
	t.Logf("control: %d of %d racing opens mis-recorded with verification off", wrong, pnrN)
}

// pnrCwdRace counts as pnrOpenRace does.
func pnrCwdRace(t *testing.T) (wrong, unnamed int, rc *CommandRun) {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"A", "B"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < pnrN; i++ {
			if err := os.WriteFile(filepath.Join(dir, d, fmt.Sprintf("f%04d", i)), []byte(d), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	rc = pnrSetup(t, pnrCwdEnv, dir)
	actual, err := os.ReadFile(filepath.Join(dir, "actual"))
	if err != nil || len(actual) != pnrN {
		t.Fatalf("the tracee reported %d opens (%v), want %d", len(actual), err, pnrN)
	}
	real, _ := filepath.EvalSymlinks(dir)
	rec := pnrRecordedOpens(rc)
	for i := 0; i < pnrN; i++ {
		got, other := string(actual[i]), "A"
		if got == "A" {
			other = "B"
		}
		if rec[filepath.Join(real, other, fmt.Sprintf("f%04d", i))] {
			wrong++
		} else if !rec[filepath.Join(real, got, fmt.Sprintf("f%04d", i))] {
			unnamed++
		}
	}
	return wrong, unnamed, rc
}

func TestPtraceRelativeOpenNamesTheDirectoryTheKernelUsedNotTheCwdItReadLater(t *testing.T) {
	wrong, unnamed, rc := pnrCwdRace(t)
	if wrong != 0 {
		t.Fatalf("%d of %d relative opens racing a sibling chdir were recorded under the wrong directory", wrong, pnrN)
	}
	pnrUnnamedAreCounted(t, unnamed, rc)
	if g, ok := pnrCoverageHas(rc, GapPathNameRace); !ok || g.Count == 0 {
		t.Fatalf("the name race was corrected but not reported: %+v", rc.Summary.Coverage.Gaps)
	}
}

func TestPtraceRelativeOpenRaceControlWithoutVerificationLosesIt(t *testing.T) {
	prev := ptraceVerifyNames
	ptraceVerifyNames = false
	t.Cleanup(func() { ptraceVerifyNames = prev })
	wrong, _, _ := pnrCwdRace(t)
	if wrong == 0 {
		t.Fatalf("0 of %d racing relative opens were mis-recorded with verification off: this test cannot fail", pnrN)
	}
	t.Logf("control: %d of %d mis-recorded with verification off", wrong, pnrN)
}

// A rename the kernel refused is not a rename. The tracer used to record it at
// syscall entry, before the kernel had said.
func TestPtraceFailedRenameRecordsNothing(t *testing.T) {
	dir := t.TempDir()
	rc := pnrSetup(t, pnrFailEnv, dir)
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil && len(fo.Renames) != 0 {
			t.Fatalf("a rename that failed with ENOENT was recorded: %+v", fo.Renames)
		}
	}
}

// With no race, nothing is flagged and the common names are exactly what the
// build wrote.
func TestPtraceNoRaceNoNameGap(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, traceModeNamePtrace)
	t.Setenv(EnvVarFanotify, "off")
	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(in, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	// /proc/self/maps is the tracee's, not cilock's: the same file under two
	// names, which must not read as a race (every Go program opens it).
	rc, err := runAutoTraced(t, dir, []string{sh, "-c", "cat in.txt >/dev/null; cd .. && cat " + in + " >/dev/null; cat /proc/self/maps >/dev/null"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if n := rc.Summary.Diagnostics.PtraceNameRaces; n != 0 {
		t.Errorf("%d name races reported for a build that raced nothing", n)
	}
	if _, ok := pnrCoverageHas(rc, GapPathNameRace); ok {
		t.Error("a name-race gap on a run with no race")
	}
	real, _ := filepath.EvalSymlinks(in)
	if !pnrRecordedOpens(rc)[real] {
		t.Errorf("%s was not recorded", real)
	}
}

// The same tracees run under the eBPF backend by setting COMMANDRUN_TEST_PNR_OPEN_DIR,
// COMMANDRUN_TEST_PNR_CWD_DIR or COMMANDRUN_TEST_PNR_RENAME_DIR in the environment of
// `cilock run --capture-mode trace:ebpf -- <this test binary>` (the init above
// runs the tracee and exits), then reading openedFiles, unhashedOpens and
// fileOps.renames out of the attestation. The package tests do not arm eBPF on a
// shared host (#11877), so that comparison is made by hand (see #13423).

// ---- directories: renamed and removed, no race ------------------------------------

const pnrDirN = 200

// pnrDirMoveTracee renames dir/dNNNN to dir/eNNNN, and removes dir/rNNNN, with
// nothing racing. Every move and removal must be recorded.
func pnrDirMoveTracee(dir string) int {
	for i := 0; i < pnrDirN; i++ {
		if err := unix.Rename(fmt.Sprintf("%s/d%04d", dir, i), fmt.Sprintf("%s/e%04d", dir, i)); err != nil {
			return 100 + int(err.(unix.Errno)) //nolint:errorlint // a raw syscall error
		}
		if err := unix.Rmdir(fmt.Sprintf("%s/r%04d", dir, i)); err != nil {
			return 200 + int(err.(unix.Errno)) //nolint:errorlint // a raw syscall error
		}
	}
	return 0
}

// Directories have two or more links on ext4 and cannot be hard-linked, so
// the hard-link rule must not make a plain directory move unproven (second
// review of #13462).
func TestPtraceDirectoryMovesAndRemovalsAreRecorded(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < pnrDirN; i++ {
		d := filepath.Join(dir, fmt.Sprintf("d%04d", i))
		if err := os.MkdirAll(filepath.Join(d, "sub"), 0o755); err != nil { // nlink 3
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, fmt.Sprintf("r%04d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rc := pnrSetup(t, pnrDirMoveEnv, dir)
	real, _ := filepath.EvalSymlinks(dir)
	moved, removed := map[string]bool{}, map[string]bool{}
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, r := range fo.Renames {
				moved[r.OldPath] = r.NewPath == filepath.Join(real, "e"+strings.TrimPrefix(filepath.Base(r.OldPath), "d"))
			}
			for _, d := range fo.Deletes {
				removed[d.Path] = true
			}
		}
	}
	for i := 0; i < pnrDirN; i++ {
		if !moved[filepath.Join(real, fmt.Sprintf("d%04d", i))] {
			t.Errorf("directory move d%04d -> e%04d not recorded", i, i)
		}
		if !removed[filepath.Join(real, fmt.Sprintf("r%04d", i))] {
			t.Errorf("rmdir r%04d not recorded", i)
		}
	}
	// Every ptrace rename and removal is recorded unproven; none is a race.
	if n := rc.Summary.Diagnostics.PtraceNameRaces; n != 0 {
		t.Errorf("%d name races for a build that raced nothing", n)
		for i := range rc.Processes {
			for _, ev := range rc.Processes[i].SyscallEvents {
				if strings.Contains(ev.Detail, "race") || strings.Contains(ev.Detail, "unproven") {
					t.Logf("  %s: %s", ev.Syscall, ev.Detail)
				}
			}
		}
	}
}

// Fourth review of #13462: every sibling descriptor mutation adds a range to
// every pending open, so an open blocked on a FIFO while a sibling closes in
// a loop grew the tracer without limit. The ranges are bounded, and past the
// bound the open counts every descriptor as replaceable: unproven, not trusted.
func TestPendingOpenChurnIsBoundedAndFailsClosed(t *testing.T) {
	p := newDigestTestContext(t)
	const opener, sib = 1<<22 + 1, 1<<22 + 2 // threads of one group
	p.threadGroup = map[int]int{opener: opener, sib: opener}
	p.pendingOpens = map[int]pendingOpen{opener: {path: "/fifo"}}
	const fd = 7
	for i := 0; i < 100000; i++ {
		p.noteFDMutation(sib, fdRange{lo: fd + 1, hi: fd + 1}) // never fd itself
	}
	po := p.pendingOpens[opener]
	if len(po.churn) > maxChurnRanges {
		t.Fatalf("a pending open holds %d ranges, want at most %d", len(po.churn), maxChurnRanges)
	}
	if !po.fdChurned(fd) {
		t.Error("past the bound the open must count its descriptor as replaceable, or the dropped ranges become trust")
	}
}

// Sixth review of #13462: the ranges an open starts with (mutations already
// in flight when it entered) were taken whole, so only later additions were
// bounded. The same bound applies from the start.
func TestPendingOpenInitialChurnIsBounded(t *testing.T) {
	p := newDigestTestContext(t)
	const opener = 1<<22 + 1
	p.threadGroup = map[int]int{opener: opener}
	p.fdMutations = map[int]fdRange{}
	for i := 0; i < 1000; i++ {
		sib := 1<<22 + 10 + i
		p.threadGroup[sib] = opener
		p.fdMutations[sib] = fdRange{lo: 100, hi: 100}
	}
	rs := p.fdMutationsInFlight(opener)
	if len(rs) > maxChurnRanges {
		t.Fatalf("an open starts with %d ranges, want at most %d", len(rs), maxChurnRanges)
	}
	if !(pendingOpen{churn: rs}).fdChurned(7) {
		t.Error("past the bound every descriptor must count as replaceable")
	}
}

// Seventh review of #13462: openName's last check walked the path again and,
// when the walk named the opened file, returned the FIRST reading. A sibling
// that moves the cwd to B before that reading and back to A before the walk
// made /B/f pass for the /A/f the kernel opened, with no counter moved. The
// name returned is the one validated.
func TestOpenNameReturnsTheNameItValidated(t *testing.T) {
	root := realTempDir(t)
	a, b := filepath.Join(root, "A"), filepath.Join(root, "B")
	for _, d := range []string{a, b} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(a, "f"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The opener is a stand-in tracee, so the cwd read is one this test
	// moves: this process's is the leader's, which t.Chdir may not move
	// (#14020). It holds A/f on fd 3, starts in B (the cwd the first
	// reading sees), and goes back to A on step, before the walk.
	const fd = 3
	pid, step := standInTracee(t, root, `exec 3<"$1/f" && cd "$2" && echo ready && read -r x && cd "$1" && echo moved && read -r x`, a, b)
	prev := openNameWalkGate
	openNameWalkGate = step
	t.Cleanup(func() { openNameWalkGate = prev })
	p := newDigestTestContext(t)
	got := p.openName(pid, pendingOpen{path: "f", dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, int64(fd), fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	if want := filepath.Join(a, "f"); got != want {
		t.Errorf("openName = %q, want %q: the kernel opened A/f, and the name returned must be the one the check validated", got, want)
	}
}

// Eighth review of #13462: an open whose descriptor names no path (a pipe
// reached through /proc/self/fd/N) was kept under the name read at entry with
// no counter moved, so a sibling rewriting an ordinary filename to that proc
// path got a false name signed. It is counted unproven.
func TestOpenOfAnObjectWithNoPathIsUnproven(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[0]); _ = unix.Close(fds[1]) })
	pid := os.Getpid()
	p := newDigestTestContext(t)
	got := p.openName(pid, pendingOpen{path: "/etc/hostname", dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY},
		int64(fds[0]), fmt.Sprintf("/proc/%d/fd/%d", pid, fds[0]))
	if p.namesUnproven != 1 {
		t.Errorf("namesUnproven = %d, want 1: the kernel opened a pipe, so %q is not checked", p.namesUnproven, got)
	}
}

// A churned open (a task sharing the descriptor table had a close, dup2,
// dup3 or close_range in flight) was named from the cwd as read at the exit
// stop, with nothing checking it. The Go runtime alone makes that churn: a
// sibling thread closes the descriptor it read /sys/devices/system/cpu/online
// through, and the opener can be handed that number while the close's exit
// stop is unread. A CLONE_FS sibling that moved the cwd after the kernel's
// walk then had another directory's file signed. This is that interleaving
// held still: the kernel opened B/f (fd 3), the cwd is back in A, and a close
// covering fd 3 was in flight. A/f must never be the name.
func TestChurnedOpenIsNeverNamedFromALaterCwd(t *testing.T) {
	root := realTempDir(t)
	a, b := filepath.Join(root, "A"), filepath.Join(root, "B")
	for _, d := range []string{a, b} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "f"), []byte(filepath.Base(d)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const fd = 3
	pid, _ := standInTracee(t, root, `exec 3<"$1/f" && cd "$2" && echo ready && read -r x`, b, a)
	p := newDigestTestContext(t)
	po := pendingOpen{path: "f", dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}
	po.addChurn(fdRange{lo: fd, hi: fd})
	got := p.openName(pid, po, int64(fd), fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	if got == filepath.Join(a, "f") {
		t.Fatalf("openName = %q: the kernel opened %s, and a churned open was named from the cwd read after it", got, filepath.Join(b, "f"))
	}
	if p.namesUnproven != 1 {
		t.Errorf("namesUnproven = %d, want 1: a churned open is never proven", p.namesUnproven)
	}
	if got != "" {
		t.Errorf("openName = %q: a churned open has no name", got)
	}
	// Agreement is not proof either (Codex on #15822): the entry saw A, the
	// kernel walked B, and the sibling then put A/f on the descriptor and
	// moved the cwd back. Descriptor, cwd and path all say A/f.
	pid, _ = standInTracee(t, root, `exec 3<"$1/f" && cd "$1" && echo ready && read -r x`, a)
	if got := p.openName(pid, po, int64(fd), fmt.Sprintf("/proc/%d/fd/%d", pid, fd)); got != "" {
		t.Errorf("openName = %q: a sibling can put any file on a churned descriptor, the one the name agrees with included", got)
	}
}
