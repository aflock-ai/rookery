// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux && (amd64 || arm64)

package commandrun

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A write is evidence about the file the kernel wrote, which is the file its
// descriptor named when the kernel looked it up: after the entry stop, before
// the exit stop. A task sharing the descriptor table can put another file on
// the number in between (dup2, dup3, close and reopen, or io_uring, which no
// syscall stop sees). Then the file named at entry was not written, and
// recording it as written would make an input the build never touched a
// proven product. These drive the ptrace handlers against this test
// process's own descriptors, so the kernel's view is real and the
// interleaving is exact.
func TestPtraceWriteIsNotAttributedThroughAReplacedDescriptor(t *testing.T) {
	sys := uint64(unix.SYS_WRITE)
	for _, tc := range []struct {
		name string
		// beforeEntry runs before the write's entry stop, between after it
		// and before its exit stop.
		between      func(p *ptraceContext, fd, other int, sib int)
		beforeEntry  func(p *ptraceContext, fd int, sib int)
		wantAttached bool
	}{
		{name: "nothing touches the descriptor", wantAttached: true},
		{name: "a sibling dup2s another file onto it (its entry stop seen)",
			between: func(p *ptraceContext, fd, other, sib int) {
				p.noteFDMutation(sib, fdRange{lo: uint64(fd), hi: uint64(fd)})
				if err := unix.Dup2(other, fd); err != nil {
					panic(err)
				}
			}},
		{name: "the descriptor is replaced with no syscall stop (io_uring)",
			between: func(p *ptraceContext, fd, other, _ int) {
				if err := unix.Dup2(other, fd); err != nil {
					panic(err)
				}
			}},
		{name: "a sibling's dup2 entered before the write and runs during it",
			beforeEntry: func(p *ptraceContext, fd, sib int) {
				p.noteFDMutation(sib, fdRange{lo: uint64(fd), hi: uint64(fd)})
			},
			between: func(p *ptraceContext, fd, other, _ int) {
				if err := unix.Dup2(other, fd); err != nil {
					panic(err)
				}
			}},
		{name: "io_uring in use: replaced and put back with no syscall stop",
			beforeEntry: func(p *ptraceContext, _, _ int) { p.ioUringUntraced = 1 },
			between: func(p *ptraceContext, fd, other, _ int) {
				tmp, err := unix.Dup(fd)
				if err != nil {
					panic(err)
				}
				_ = unix.Dup2(other, fd)
				_ = unix.Dup2(tmp, fd)
				_ = unix.Close(tmp)
			}},
		{name: "io_uring in use: nothing seen touching the descriptor",
			beforeEntry: func(p *ptraceContext, _, _ int) { p.ioUringUntraced = 1 }},
		{name: "replaced, then put back before the exit stop",
			between: func(p *ptraceContext, fd, other, sib int) {
				// Two dup2 calls, each with its own entry stop.
				p.noteFDMutation(sib, fdRange{lo: uint64(fd), hi: uint64(fd)})
				p.noteFDMutation(sib+1, fdRange{lo: uint64(fd), hi: uint64(fd)})
				// The kernel wrote the other file; the number names the
				// claimed one again by the exit stop.
				tmp, err := unix.Dup(fd)
				if err != nil {
					panic(err)
				}
				_ = unix.Dup2(other, fd)
				_ = unix.Dup2(tmp, fd)
				_ = unix.Close(tmp)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := realDir(t)
			claimed := filepath.Join(dir, "input.db")
			other := filepath.Join(dir, "scratch.bin")
			for _, f := range []string{claimed, other} {
				if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			cf, err := unix.Open(claimed, unix.O_WRONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			of, err := unix.Open(other, unix.O_WRONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Close(cf); _ = unix.Close(of) })

			self := os.Getpid()
			sib := self + 1<<22 // a thread of this process, as the tracer knows it
			p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{self: self, sib: self, sib + 1: self}}
			if tc.beforeEntry != nil {
				tc.beforeEntry(p, cf, sib)
			}
			p.keepFDWrite(self, cf)
			if tc.between != nil {
				tc.between(p, cf, of, sib)
			}
			p.handleWriteExit(self, openFamilyExitRegs(sys, 5))

			rec := p.processes[self]
			counted := false
			if rec != nil && rec.FileOps != nil {
				for _, w := range rec.FileOps.Writes {
					if w.Path == claimed && w.Bytes > 0 {
						counted = true
					}
				}
			}
			inode := false
			if rec != nil {
				id := idOf(t, claimed)
				for w := range rec.writtenInodes {
					if w.dev == id.dev && w.ino == id.ino {
						inode = true
					}
				}
			}
			if tc.wantAttached {
				if !counted || !inode {
					t.Fatalf("a write through an untouched descriptor was not attributed: bytes %v, inode %v", counted, inode)
				}
				return
			}
			if counted || inode {
				t.Fatalf("a write through a replaced descriptor was attributed to %s: bytes %v, inode %v", claimed, counted, inode)
			}
			if p.namesUnproven == 0 {
				t.Errorf("the ambiguous write was not counted (namesUnproven = 0)")
			}
		})
	}
}

// A file unlinked and made again at the same name is another file, even when
// it gets the same descriptor number and the same inode number: its
// generation and birth time are new. A write to the second one must be
// recorded as the second one, or the output, given an old mtime after it was
// written, is dropped although the trace saw it written.
func TestPtraceWriteToARecreatedFileRecordsTheNewFile(t *testing.T) {
	sys := uint64(unix.SYS_WRITE)
	dir := realDir(t)
	out := filepath.Join(dir, "out.bin")
	self := os.Getpid()
	p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{self: self}}

	open := func() int {
		fd, err := unix.Open(out, unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		return fd
	}
	write := func(fd int) {
		if _, err := unix.Write(fd, []byte("output")); err != nil {
			t.Fatal(err)
		}
		p.keepFDWrite(self, fd)
		p.handleWriteExit(self, openFamilyExitRegs(sys, 6))
	}
	fd := open()
	write(fd)
	first := idOf(t, out)
	// Make it again until the filesystem hands back the same inode number,
	// on the same descriptor number.
	reused := false
	for i := 0; i < 64 && !reused; i++ {
		// Past a tick of the coarse clock that stamps birth times, so the
		// new file's differs from the first one's.
		time.Sleep(20 * time.Millisecond)
		_ = unix.Close(fd)
		if err := os.Remove(out); err != nil {
			t.Fatal(err)
		}
		nfd := open()
		if nfd != fd {
			if err := unix.Dup2(nfd, fd); err != nil {
				t.Fatal(err)
			}
			_ = unix.Close(nfd)
		}
		reused = idOf(t, out).ino == first.ino
	}
	if !reused {
		t.Skip("the filesystem did not reuse the inode number")
	}
	write(fd)
	_ = unix.Close(fd)
	old := time.Date(2021, 6, 7, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(out, old, old); err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Minute)
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start, Processes: p.procInfoArray()}
	if _, ok := rc.TraceOutputs()[out]; !ok {
		t.Fatalf("the written, recreated file is not a product")
	}
	checkWrittenStanding(t, rc, out)
}

// MSBuild's Copy task, eight threads at once (#17152): one thread closes a
// descriptor, another opens its output and gets the freed number, and copies
// into it while the tracer has not yet seen the close's exit stop. The close
// is then in flight over the write's whole window. One free or replacement of
// the number cannot make the write reach another file while the number names
// the pinned file at both ends: to name it again after any change takes a
// second one, and every one has an entry stop. So the write is the pinned
// file's. Recording nothing lost the copy from the products with no gap
// naming it. Two mutations of the number in flight can swap it away and
// back, and the write stays unproven.
func TestPtraceWriteBesideAClosedNumberIsTheCopysOwn(t *testing.T) {
	sys := uint64(unix.SYS_COPY_FILE_RANGE)
	for _, tc := range []struct {
		name      string
		mutations int
		want      bool
	}{
		{"a sibling's close of the number is in flight", 1, true},
		{"two siblings' mutations of the number are in flight", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgs, work := realDir(t), realDir(t)
			src := oldInput(t, pkgs, "DepA.dll", strings.Repeat("MZ dependency ", 2000))
			dst := filepath.Join(work, "DepA.dll")
			in, err := unix.Open(src, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(in) }()
			out, err := unix.Open(dst, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o744)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(out) }()

			self := os.Getpid()
			p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{self: self}}
			for i := 0; i < tc.mutations; i++ {
				sib := self + (i+1)<<22 // threads of this process, as the tracer knows them
				p.threadGroup[sib] = self
				p.noteFDMutation(sib, fdRange{lo: uint64(out), hi: uint64(out)}) //nolint:gosec // a descriptor is not negative
			}
			p.keepFDWrite(self, out)
			n, err := unix.CopyFileRange(in, nil, out, nil, 1<<20, 0)
			if err != nil || n == 0 {
				t.Fatalf("copy_file_range: %d, %v", n, err)
			}
			p.handleWriteExit(self, openFamilyExitRegs(sys, uint64(n))) //nolint:gosec // n is positive
			p.fdMutations = nil                                         // the closes' exit stops
			if err := os.Chtimes(dst, mtimeKeepOld, mtimeKeepOld); err != nil {
				t.Fatal(err)
			}
			start := time.Now().Add(-time.Minute)
			rc := &CommandRun{traceeWorkdir: work, traceStartTime: start, traceStartCoarse: start, Processes: p.procInfoArray()}
			_, got := rc.TraceOutputs()[dst]
			if tc.want {
				if !got {
					t.Fatalf("the copy is not a product (names unproven %d)", p.namesUnproven)
				}
				checkWrittenStanding(t, rc, dst)
				return
			}
			if got && !slices.Contains(rc.productsUnproven, dst) {
				t.Errorf("a write two mutations could have redirected made %s a proven product", dst)
			}
			if p.namesUnproven == 0 {
				t.Error("the unproven write was not counted")
			}
		})
	}
}

// A Go build (cmd/go, compile, link) is dozens of threads on one descriptor
// table, opening and closing other files the whole time a write to the cache
// is held between its entry and exit stops. On a two-core runner the tracer
// reached the write's exit stop after more than maxChurnRanges of those
// mutations, the write's ranges collapsed to "every descriptor, twice", and
// the write was counted unproven although no mutation touched its number.
// The judge then refused the trace ("write" with no path), main's
// TestRealGoBuildUnplacedReadsDoNotRise in the merge queue (run 43332912691).
// A write's descriptor is known at entry, so only mutations of that number
// can redirect it: any number of mutations of other numbers leaves it proven,
// and two of its own still leave it unproven.
func TestPtraceWriteIsNotUnprovenByMutationsOfOtherNumbers(t *testing.T) {
	for _, tc := range []struct {
		name        string
		ownInFlight int // mutations of the write's number, in flight at entry
		others      int // mutations of other numbers, before entry and during the write
		want        bool
	}{
		{"many siblings mutate other numbers", 0, 4 * maxChurnRanges, true},
		{"one mutation of the number, many of others", 1, 4 * maxChurnRanges, true},
		{"two mutations of the number, many of others", 2, 4 * maxChurnRanges, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := realDir(t)
			dst := filepath.Join(work, "_pkg_.a")
			out, err := unix.Open(dst, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(out) }()

			self := os.Getpid()
			p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{self: self}}
			sib := func(i int) int { s := self + (i+1)<<22; p.threadGroup[s] = self; return s }
			other := fdRange{lo: uint64(out) + 1, hi: uint64(out) + 1} //nolint:gosec // a descriptor is not negative
			for i := 0; i < tc.ownInFlight; i++ {
				p.noteFDMutation(sib(i), fdRange{lo: uint64(out), hi: uint64(out)}) //nolint:gosec // a descriptor is not negative
			}
			for i := 0; i < tc.others; i++ { // in flight when the write enters
				p.noteFDMutation(sib(tc.ownInFlight+i), other)
			}
			p.keepFDWrite(self, out)
			for i := 0; i < tc.others; i++ { // entered while the write is held
				p.noteFDMutation(sib(tc.ownInFlight+tc.others+i), other)
			}
			n, err := unix.Write(out, []byte("!<arch>\n"))
			if err != nil || n == 0 {
				t.Fatalf("write: %d, %v", n, err)
			}
			p.handleWriteExit(self, openFamilyExitRegs(uint64(unix.SYS_WRITE), uint64(n))) //nolint:gosec // n is positive
			p.fdMutations = nil
			if tc.want {
				if p.namesUnproven != 0 {
					t.Fatalf("a write whose number no mutation touched was counted unproven (%d)", p.namesUnproven)
				}
				if events := p.getProcInfo(self).SyscallEvents; len(events) != 0 {
					t.Fatalf("a proven write left a pathless event: %+v", events)
				}
				return
			}
			if p.namesUnproven == 0 {
				t.Error("a write two mutations of its number could have redirected was not counted unproven")
			}
			// The note says which check failed, so a refused trace is
			// diagnosable from its log alone.
			events := p.getProcInfo(self).SyscallEvents
			if len(events) != 1 || events[0].Path != "" || !strings.Contains(events[0].Detail, "(2 mutations of the number in flight, pinned true: task ") || !strings.Contains(events[0].Detail, "had it in flight when the write began (thread group ") {
				t.Errorf("unproven write note: %+v", events)
			}
		})
	}
}

// A close, dup2 or dup3 whose entry stop the tracer saw and resumed has run
// once its task is stopped again, though the tracer has not handled that
// exit stop yet: a task resumed from an entry stop next stops at or after the
// call's exit. Merge queue run 43383279777 (a two-core runner) refused a cold
// go build three times out of three for a compile's _pkg_.a write on
// descriptor 7, counted unproven for "2 mutations of the number in flight":
// two closes of 7, already run (7 was free when the compile opened _pkg_.a),
// whose exit stops the tracer had not reached. Such a mutation is settled and
// cannot redirect the write. One the tracer has not resumed (parked at its
// entry stop), or whose task is still running, can, and still counts; so do
// mutations entered after the write's entry stop.
func TestPtraceWriteIsNotUnprovenBySettledMutations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		resumed bool // the tracer resumed both siblings from their entry stops
		halted  bool // both siblings are in a stop now
		during  int  // mutations of the number entered while the write is held
		want    bool
	}{
		{"two resumed mutations whose tasks are stopped", true, true, 0, true},
		{"two resumed mutations whose tasks still run", true, false, 0, false},
		{"two mutations parked at their entry stops", false, true, 0, false},
		{"settled mutations, then two entered during the write", true, true, 2, false},
		{"settled mutations, then one entered during the write", true, true, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := taskHalted
			taskHalted = func(int) bool { return tc.halted }
			t.Cleanup(func() { taskHalted = prev })

			work := realDir(t)
			out, err := unix.Open(filepath.Join(work, "_pkg_.a"), unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(out) }()
			own := fdRange{lo: uint64(out), hi: uint64(out)} //nolint:gosec // a descriptor is not negative

			self := os.Getpid()
			p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{self: self}}
			sib := func(i int) int { s := self + (i+1)<<22; p.threadGroup[s] = self; return s }
			for i := 0; i < 2; i++ {
				p.noteFDMutation(sib(i), own)
				if tc.resumed {
					p.noteResumed(sib(i))
				}
			}
			p.keepFDWrite(self, out)
			for i := 0; i < tc.during; i++ {
				p.noteFDMutation(sib(2+i), own)
				p.noteResumed(sib(2 + i))
			}
			n, err := unix.Write(out, []byte("!<arch>\n"))
			if err != nil || n == 0 {
				t.Fatalf("write: %d, %v", n, err)
			}
			p.handleWriteExit(self, openFamilyExitRegs(uint64(unix.SYS_WRITE), uint64(n))) //nolint:gosec // n is positive
			if got := p.namesUnproven == 0; got != tc.want {
				t.Fatalf("write proven = %v, want %v (events %+v)", got, tc.want, p.getProcInfo(self).SyscallEvents)
			}
		})
	}
}

// taskHalted reads the kernel's own state of a task: a stopped one is
// halted, a sleeping or running one is not, and one that is gone, or whose
// stat names another task, is not either (its tid may be another PID
// namespace's, or reused).
func TestTaskHaltedReadsTheTaskState(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	cmd := exec.Command(sleep, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	waitHalted := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for taskHalted(pid) != want {
			if time.Now().After(deadline) {
				t.Fatalf("taskHalted(%d) never became %v", pid, want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitHalted(false)
	if err := unix.Kill(pid, unix.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	waitHalted(true)
	if err := unix.Kill(pid, unix.SIGCONT); err != nil {
		t.Fatal(err)
	}
	waitHalted(false)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if taskHalted(pid) {
		t.Errorf("a reaped task, whose stat is gone, read as halted")
	}
}

// An open has the same exposure: a sibling's close of the number the open is
// handed, already run but its exit stop unread, made the open churned and
// unrecorded. The Go runtime does this at start (it closes the descriptor it
// read /sys/devices/system/cpu/online through on another thread), and an
// O_CREAT|O_EXCL open churned that way is never bound to the file it made,
// which is how the merge queue's run 43383279777 left an empty file made with
// O_EXCL unbound by birth time. A settled mutation ran before the open's
// entry stop and is left out; one still able to run, or entered after the
// open's entry stop, is kept.
func TestPtraceOpenIsNotChurnedBySettledMutations(t *testing.T) {
	const fd = 3
	for _, tc := range []struct {
		name            string
		resumed, halted bool
		during          bool // a mutation of fd entered while the open is held
		want            bool // churned
	}{
		{"resumed and stopped: settled", true, true, false, false},
		{"resumed and still running", true, false, false, true},
		{"parked at its entry stop", false, true, false, true},
		{"settled, then one entered during the open", true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := taskHalted
			taskHalted = func(int) bool { return tc.halted }
			t.Cleanup(func() { taskHalted = prev })
			self := os.Getpid()
			sib := self + 1<<22
			p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{self: self, sib: self, sib + 1: self}}
			p.noteFDMutation(sib, fdRange{lo: fd, hi: fd})
			if tc.resumed {
				p.noteResumed(sib)
			}
			p.keepPendingOpen(self, pendingOpen{path: "f", dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY})
			if tc.during {
				p.noteFDMutation(sib+1, fdRange{lo: fd, hi: fd})
			}
			if got := p.pendingOpens[self].fdChurned(fd); got != tc.want {
				t.Fatalf("churned = %v, want %v", got, tc.want)
			}
		})
	}
}

// Codex, #19515: the note an unproven write leaves names who had its descriptor
// in flight, and the note is attested evidence: the same mutations must give
// the same words. More mutations than maxChurnBy are named in task id order,
// whatever order the tracer's map yields them in.
func TestFdMutationsOfNamesTheSameTasksInTaskIDOrder(t *testing.T) {
	self := os.Getpid()
	p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{self: self}}
	const fd = 7
	var tids []int
	for i := 0; i < 3*maxChurnBy; i++ {
		s := self + (i+1)<<22
		p.threadGroup[s] = self
		p.noteFDMutation(s, fdRange{lo: fd, hi: fd})
		tids = append(tids, s)
	}
	slices.Sort(tids)
	want := make([]string, 0, maxChurnBy)
	for _, tid := range tids[:maxChurnBy] {
		want = append(want, fmt.Sprintf("task %d had it in flight when the write began (thread group %d)", tid, self))
	}
	for i := 0; i < 100; i++ { // Go randomises map order on every range
		_, by := p.fdMutationsOf(self, fd)
		if !slices.Equal(by, want) {
			t.Fatalf("run %d: named %q, want the %d lowest task ids %q", i, by, maxChurnBy, want)
		}
	}
}
