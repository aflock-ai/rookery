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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// pidOfPidfd reads the pid a pidfd names from /proc/self/fdinfo.
func pidOfPidfd(t *testing.T, fd int) int {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		t.Errorf("fdinfo %d: %v", fd, err)
		return -1
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Pid:"); ok {
			pid, _ := strconv.Atoi(strings.TrimSpace(v))
			return pid
		}
	}
	return -1
}

// startOrphan runs a command that backgrounds a setsid'd sleep and exits, as a
// build that daemonises its work does, and returns the orphan's pid.
func startOrphan(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("/bin/sh", "-c", "setsid sleep 30 </dev/null >/dev/null 2>&1 & echo $!").Output()
	if err != nil {
		t.Fatalf("start orphan: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("orphan pid %q: %v", out, err)
	}
	t.Cleanup(func() { _ = unix.Kill(pid, unix.SIGKILL) })
	return pid
}

// running reports whether pid is a live, non-zombie process.
func running(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	return i >= 0 && !strings.HasPrefix(strings.TrimSpace(s[i+1:]), "Z")
}

func waitNotRunning(pid int) bool {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if !running(pid) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// needPidfdOpen skips a test that drives the real scan where the kernel has
// no pidfd_open (Linux 5.3; RHEL 8's 4.18 returns ENOSYS). killEBPFSurvivors
// runs only under the eBPF tracer, which needs BPF task storage (Linux 5.11),
// so no kernel that runs it lacks pidfd_open; there the scan fails closed on
// its first pidfd and every assertion below would test that failure instead.
func needPidfdOpen(t *testing.T) {
	t.Helper()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if errors.Is(err, unix.ENOSYS) {
		t.Skip("no pidfd_open on this kernel (before 5.3), so no eBPF survivor scan runs here: the eBPF tracer needs Linux 5.11")
	}
	if err != nil {
		t.Fatalf("pidfd_open self: %v", err)
	}
	_ = unix.Close(fd)
}

// still counts forks: the fork counter of a kernel where nothing forks.
func still() (uint64, uint64, error) { return 7, 0, nil }

// A descendant the command left running (setsid'd, reparented away from
// cilock) carries the build's lineage and is killed and counted. So is a
// lineage process whose parent is cilock (CLONE_PARENT gives a build child
// that parent): the traced command is the only process cilock starts while
// the filter is on. A process without lineage is never touched (#15935).
func TestKillEBPFSurvivorsKillsEveryLineageProcessButCilock(t *testing.T) {
	needPidfdOpen(t)
	orphan := startOrphan(t)
	adopted := exec.Command("sleep", "30")
	if err := adopted.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adopted.Process.Kill(); _ = adopted.Wait() })
	stranger := exec.Command("sleep", "30")
	if err := stranger.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stranger.Process.Kill(); _ = stranger.Wait() })

	lineage := map[int]bool{orphan: true, adopted.Process.Pid: true, os.Getpid(): true}
	k := killEBPFSurvivors(func(fd int) (bool, error) { return lineage[pidOfPidfd(t, fd)], nil }, still, time.Now().Add(5*time.Second))

	if !waitNotRunning(orphan) {
		t.Errorf("the orphan %d is still running after the kill", orphan)
	}
	if !waitNotRunning(adopted.Process.Pid) {
		t.Errorf("a lineage process whose parent is cilock is still running after the kill")
	}
	if k.killed != 2 || k.unconfirmed != 0 {
		t.Errorf("killed=%d unconfirmed=%d, want 2 and 0 (names %v)", k.killed, k.unconfirmed, k.names)
	}
	if !running(stranger.Process.Pid) {
		t.Errorf("a process without lineage was killed")
	}
}

// A lineage process that forks and exits between the /proc listing and its
// own check leaves a child the listing missed. The kernel's lineage fork count
// moved during that scan, so the scan runs again and finds the child. Here the
// child is hidden from the first scan (its lineage reads false, as if the
// listing had passed it) and the count moves across it.
func TestKillEBPFSurvivorsRescansWhenALineageForkRacedTheScan(t *testing.T) {
	needPidfdOpen(t)
	child := startOrphan(t)
	calls, visible := 0, false
	forks := func() (uint64, uint64, error) {
		calls++
		if calls == 2 { // after the first, empty scan: the fork it raced lands
			visible = true
		}
		if visible {
			return 1, 0, nil
		}
		return 0, 0, nil
	}
	k := killEBPFSurvivors(func(fd int) (bool, error) {
		return visible && pidOfPidfd(t, fd) == child, nil
	}, forks, time.Now().Add(5*time.Second))
	if !waitNotRunning(child) {
		t.Errorf("the child forked during the scan is still running: the empty scan was taken as settled")
	}
	if k.killed != 1 || k.unconfirmed != 0 {
		t.Errorf("killed=%d unconfirmed=%d, want 1 and 0 (names %v)", k.killed, k.unconfirmed, k.names)
	}
}

// With no readable fork count the scan cannot prove it missed nothing: it is
// unconfirmed, never clean.
func TestKillEBPFSurvivorsWithoutAForkCountIsUnconfirmed(t *testing.T) {
	needPidfdOpen(t)
	k := killEBPFSurvivors(func(int) (bool, error) { return false, nil },
		func() (uint64, uint64, error) { return 0, 0, errors.New("no counted lineage fork hook") }, time.Now().Add(time.Second))
	if k.unconfirmed == 0 {
		t.Fatalf("an unreadable fork count was taken as settled: %+v", k)
	}
}

// A pidfd_open that fails for a live process (a seccomp profile returning
// EPERM) fails the scan as unconfirmed instead of reading as "none left".
func TestKillEBPFSurvivorsPidfdOpenDeniedIsUnconfirmed(t *testing.T) {
	orphan := startOrphan(t)
	old := pidfdOpen
	pidfdOpen = func(int, int) (int, error) { return -1, unix.EPERM }
	t.Cleanup(func() { pidfdOpen = old })
	k := killEBPFSurvivors(func(int) (bool, error) { return true, nil }, still, time.Now().Add(time.Second))
	if k.unconfirmed == 0 {
		t.Fatalf("pidfd_open EPERM was read as no survivor: %+v", k)
	}
	if !running(orphan) {
		t.Errorf("killed with no pidfd")
	}
}

// A process whose lineage cannot be read is not killed and is not called
// clean: it is counted unconfirmed (fail closed).
func TestKillEBPFSurvivorsCountsAnUnreadableLineage(t *testing.T) {
	needPidfdOpen(t)
	orphan := startOrphan(t)
	k := killEBPFSurvivors(func(fd int) (bool, error) {
		if pidOfPidfd(t, fd) == orphan {
			return false, errors.New("task_storage lookup: boom")
		}
		return false, nil
	}, still, time.Now().Add(5*time.Second))
	if k.unconfirmed == 0 {
		t.Errorf("an unreadable lineage was counted clean: %+v", k)
	}
	if k.killed != 0 {
		t.Errorf("killed=%d, want 0", k.killed)
	}
	if !running(orphan) {
		t.Errorf("a process whose lineage was unreadable was killed")
	}
}

// The coverage turns the unconfirmed count into the descendants-unconfirmed-dead gap.
func TestEBPFDescendantsUnconfirmedIsAGap(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Diagnostics: TraceDiagnostics{EBPFDescendantsUnconfirmed: 2},
	})
	for _, g := range c.Gaps {
		if g.Kind == GapDescendantsUnconfirmed && g.Count == 2 {
			return
		}
	}
	t.Fatalf("no %s gap of count 2: %+v", GapDescendantsUnconfirmed, c.Gaps)
}

// A lineage fork whose child the kernel could not mark leaves a child no
// lineage read finds: an otherwise empty, steady scan is still unconfirmed.
func TestKillEBPFSurvivorsUnmarkedForkIsUnconfirmed(t *testing.T) {
	needPidfdOpen(t)
	k := killEBPFSurvivors(func(int) (bool, error) { return false, nil },
		func() (uint64, uint64, error) { return 9, 1, nil }, time.Now().Add(time.Second))
	if k.unconfirmed == 0 {
		t.Fatalf("an unmarked lineage child was taken as none left: %+v", k)
	}
}

// A /proc that may hide live processes (hidepid, another pid namespace) makes
// the scan unconfirmed, and what it can see is still killed.
func TestKillEBPFSurvivorsIncompleteListingIsUnconfirmed(t *testing.T) {
	needPidfdOpen(t)
	orphan := startOrphan(t)
	old := procListingComplete
	procListingComplete = func() error { return errors.New("hidepid=invisible") }
	t.Cleanup(func() { procListingComplete = old })
	k := killEBPFSurvivors(func(fd int) (bool, error) { return pidOfPidfd(t, fd) == orphan, nil }, still, time.Now().Add(5*time.Second))
	if k.unconfirmed == 0 {
		t.Errorf("a listing that may hide processes was taken as complete: %+v", k)
	}
	if k.killed != 1 || !waitNotRunning(orphan) {
		t.Errorf("killed=%d, want the visible survivor killed", k.killed)
	}
}

// procHidepid reads the procfs this process sees, and the live listing check
// passes on an ordinary /proc.
func TestProcHidepidReadsTheProcMount(t *testing.T) {
	if _, err := procHidepid("/proc"); err != nil {
		t.Fatalf("procHidepid(/proc): %v", err)
	}
	if _, err := procHidepid("/no/such/mount"); err == nil {
		t.Fatalf("a directory with no mount was read as a procfs without hidepid")
	}
}

// A survivor whose kill is refused (a seccomp profile denying
// pidfd_send_signal) is one unconfirmed process however many times the scan
// runs: the count is processes, not retries.
func TestKillEBPFSurvivorsRefusedKillCountsOnce(t *testing.T) {
	needPidfdOpen(t)
	orphan := startOrphan(t)
	old := pidfdSendSignal
	pidfdSendSignal = func(int, unix.Signal, *unix.Siginfo, int) error { return unix.EPERM }
	t.Cleanup(func() { pidfdSendSignal = old })
	k := killEBPFSurvivors(func(fd int) (bool, error) { return pidOfPidfd(t, fd) == orphan, nil }, still, time.Now().Add(time.Second))
	if k.unconfirmed != 1 || k.killed != 0 {
		t.Fatalf("killed=%d unconfirmed=%d, want 0 and 1 (names %v)", k.killed, k.unconfirmed, k.names)
	}
}

// With no fork count the scan still kills the survivors it can see, and is
// unconfirmed.
func TestKillEBPFSurvivorsWithoutAForkCountStillKills(t *testing.T) {
	needPidfdOpen(t)
	orphan := startOrphan(t)
	k := killEBPFSurvivors(func(fd int) (bool, error) { return pidOfPidfd(t, fd) == orphan, nil },
		func() (uint64, uint64, error) { return 0, 0, errors.New("no counted lineage fork hook") }, time.Now().Add(5*time.Second))
	if k.killed != 1 || !waitNotRunning(orphan) {
		t.Errorf("killed=%d, want the visible survivor killed", k.killed)
	}
	if k.unconfirmed == 0 {
		t.Errorf("a scan with no fork count was taken as settled: %+v", k)
	}
}

// A scan that fails part-way (the descriptor limit reached on a large worker
// pool) still kills the survivors it found before the failure, and is
// unconfirmed.
func TestKillEBPFSurvivorsScanFailureStillKillsWhatItFound(t *testing.T) {
	needPidfdOpen(t)
	orphan := startOrphan(t)
	old := pidfdOpen
	seen, failed := false, false
	pidfdOpen = func(pid, flags int) (int, error) {
		if seen && pid != orphan { // the first pid listed after the orphan
			failed = true
			return -1, unix.EMFILE
		}
		seen = seen || pid == orphan
		return old(pid, flags)
	}
	t.Cleanup(func() { pidfdOpen = old })
	k := killEBPFSurvivors(func(fd int) (bool, error) { return pidOfPidfd(t, fd) == orphan, nil }, still, time.Now().Add(5*time.Second))
	if !failed {
		t.Skip("the orphan was the last process listed; no failure landed after it")
	}
	if k.killed != 1 || !waitNotRunning(orphan) {
		t.Errorf("killed=%d, want the survivor found before the failure killed (names %v)", k.killed, k.names)
	}
	if k.unconfirmed == 0 {
		t.Errorf("a scan that failed part-way was taken as settled: %+v", k)
	}
}

// Running out of descriptors part-way through a large pool kills that batch,
// which frees them, and lists again: the next batch is killed too, and the
// relisting settles on its own.
func TestKillEBPFSurvivorsOutOfDescriptorsKillsInBatches(t *testing.T) {
	needPidfdOpen(t)
	first, second := startOrphan(t), startOrphan(t)
	old := pidfdOpen
	held, tripped := false, false
	pidfdOpen = func(pid, flags int) (int, error) {
		if held && !tripped && pid != first && pid != second {
			tripped = true
			return -1, unix.EMFILE
		}
		fd, err := old(pid, flags)
		if err == nil && (pid == first || pid == second) {
			held = true // one survivor's pidfd is held: the limit hits next
		}
		return fd, err
	}
	t.Cleanup(func() { pidfdOpen = old })
	k := killEBPFSurvivors(func(fd int) (bool, error) {
		p := pidOfPidfd(t, fd)
		return p == first || p == second, nil
	}, still, time.Now().Add(5*time.Second))
	if !tripped {
		t.Skip("no process was listed after the first survivor; the limit never hit")
	}
	if !waitNotRunning(first) || !waitNotRunning(second) {
		t.Errorf("a survivor outlived the batched kill (names %v)", k.names)
	}
	if k.killed != 2 || k.unconfirmed != 0 {
		t.Errorf("killed=%d unconfirmed=%d, want 2 and 0 (names %v)", k.killed, k.unconfirmed, k.names)
	}
}

// When /proc cannot be shown to be cilock's own pid namespace's, a survivor is
// named by pid only: /proc/<pid> may describe some other process.
func TestKillEBPFSurvivorsUnverifiedProcNamesPidsOnly(t *testing.T) {
	needPidfdOpen(t)
	orphan := startOrphan(t)
	old := procListingComplete
	procListingComplete = func() error { return errors.New("procfs of another pid namespace") }
	t.Cleanup(func() { procListingComplete = old })
	k := killEBPFSurvivors(func(fd int) (bool, error) { return pidOfPidfd(t, fd) == orphan, nil }, still, time.Now().Add(5*time.Second))
	if k.killed != 1 {
		t.Fatalf("killed=%d, want 1", k.killed)
	}
	for _, n := range k.names {
		if strings.Contains(n, "sleep") {
			t.Errorf("a command line read from an unverified /proc reached the log: %q", n)
		}
	}
}

// A directory whose last mount is not a procfs is an error, not "no hidepid".
func TestProcHidepidRefusesANonProcMount(t *testing.T) {
	if _, err := procHidepid("/"); err == nil {
		t.Fatalf("the root filesystem was read as a procfs")
	}
}

// A process group leader that exits after the listing, while its group lives
// on, leaves its number held by the group: pidfd_open on it answers EINVAL on
// the 5.15 to 6.8 kernels and ESRCH on 7.0 (the ubuntu2604 kernel-matrix cell,
// run 48967414430). That process is gone and is skipped like any other;
// reading it as a failed scan left every run that raced a group leader's exit
// unconfirmed (main's trunk ring failed 4 passes on it, 2026-12-11 and 12).
func TestScanSkipsAProcessGroupLeaderThatExitedAfterTheListing(t *testing.T) {
	needPidfdOpen(t)
	cmd := exec.Command("/bin/sh", "-c", "sleep 30 </dev/null >/dev/null 2>&1 & echo $!")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("start the group: %v", err)
	}
	leader := cmd.Process.Pid
	t.Cleanup(func() { _ = unix.Kill(-leader, unix.SIGKILL) })
	if member, err := strconv.Atoi(strings.TrimSpace(string(out))); err != nil || !running(member) {
		t.Fatalf("the group's member %q is not running (%v)", out, err)
	}
	switch fd, err := unix.PidfdOpen(leader, 0); {
	case errors.Is(err, unix.EINVAL):
	case errors.Is(err, unix.ESRCH):
		t.Logf("this kernel answers ESRCH for a reaped group leader whose group lives on, so the scan's EINVAL skip is not reached here")
	default:
		if err == nil {
			_ = unix.Close(fd)
		}
		t.Fatalf("pidfd_open of the reaped group leader %d: %v, want EINVAL or ESRCH", leader, err)
	}
	fakeProc(t, map[string]string{strconv.Itoa(leader): "/"})
	fresh, unreadable, err := scanLineageSurvivors(os.Getpid(), func(int) (bool, error) { return true, nil }, nil)
	if err != nil {
		t.Fatalf("a process that exited after the listing failed the scan: %v", err)
	}
	if len(fresh) != 0 || len(unreadable) != 0 {
		t.Fatalf("fresh=%v unreadable=%v, want none", fresh, unreadable)
	}
}

// EINVAL is skipped only for a number that names no process. A live process
// whose pidfd_open answers EINVAL (as a seccomp profile can make it) fails the
// scan, so it is never read as "none left".
func TestScanFailsAnEINVALForALiveProcess(t *testing.T) {
	live := exec.Command("sleep", "30")
	if err := live.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = live.Process.Kill(); _ = live.Wait() })
	prev := pidfdOpen
	pidfdOpen = func(pid int, flags int) (int, error) {
		if pid == live.Process.Pid {
			return -1, unix.EINVAL
		}
		return -1, unix.ESRCH
	}
	t.Cleanup(func() { pidfdOpen = prev })
	_, _, err := scanLineageSurvivors(os.Getpid(), func(int) (bool, error) { return true, nil }, nil)
	if !errors.Is(err, unix.EINVAL) {
		t.Fatalf("an EINVAL for the live process %d: scan error %v, want EINVAL", live.Process.Pid, err)
	}
}
