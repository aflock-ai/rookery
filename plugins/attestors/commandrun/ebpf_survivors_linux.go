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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// ebpfSurvivorKill is what killEBPFSurvivors did: the processes it saw die,
// and how many it could not confirm dead or could not check (a process still
// alive at the deadline, one whose lineage could not be read, or one more when
// the scan never settled).
type ebpfSurvivorKill struct {
	killed      uint64
	unconfirmed uint64
	names       []string
}

// pidfdOpen is unix.PidfdOpen; tests replace it to make it fail.
var pidfdOpen = unix.PidfdOpen

// pidfdSendSignal is unix.PidfdSendSignal; tests replace it to refuse.
var pidfdSendSignal = unix.PidfdSendSignal

// killEBPFSurvivors kills every process of the build that is still running
// after the traced command exited, so none acts after the trace (#15935), the
// eBPF counterpart of the ptrace backend's killSurvivors.
//
// The build is the kernel's fork lineage (task_state.lineage): every task
// forked from cilock, or from a task that has it, since the filter was
// enabled, whatever session, process group or parent (CLONE_PARENT, a
// reparenting to init or a subreaper) it moved to. On Linux the traced command
// is the only process cilock starts while the filter is on (runCmd's
// exec.CommandContext; no attestor of the execute phase forks), so every
// lineage process other than cilock itself is the command's. lineage reads the
// bit for a task named by a pidfd, so the process checked is the process
// signalled: a pid reused after the check is never killed.
//
// The scan is settled only when it finds no live lineage process and the
// kernel's count of lineage forks (forks) did not move while it ran. A process
// that forks and exits between the listing and its own check leaves a child
// the listing may have missed; its fork moved the count, so the scan runs
// again. Everything not seen to die by the deadline, every lineage read or
// pidfd open that fails other than for a process already gone, and a scan
// that never settles (forks unreadable included) is counted unconfirmed: fail
// closed, never clean. So is a scan that cannot be complete: a lineage child
// the kernel could not mark (forks' unmarked count), which no lineage read
// finds, a /proc that hides live processes (procListingComplete), or no fork
// count at all. Those still kill what they can see.
//
// It runs when c.Wait returns, which is the command's exit plus, when a
// survivor holds the command's stdout or stderr pipe, up to commandWaitDelay
// for the copy to end. The filter is still on in that window, so what a
// survivor does there is traced, not lost.
func killEBPFSurvivors(lineage func(pidfd int) (bool, error), forks func() (count, unmarked uint64, err error), deadline time.Time) ebpfSurvivorKill {
	self := os.Getpid()
	var out ebpfSurvivorKill
	incomplete := false
	// describe names a survivor. Its pidfd is opened by number in cilock's
	// pid namespace, so when /proc cannot be shown to be that namespace's,
	// /proc/<pid> may describe another process: then the pid alone.
	describe := describeSurvivor
	if err := procListingComplete(); err != nil {
		out.names = append(out.names, "process listing incomplete: "+err.Error())
		incomplete = true
		describe = func(pid int) string { return fmt.Sprintf("pid %d", pid) }
	}
	pending := map[int]int{} // pid -> pidfd, killed, death not yet seen
	defer func() {
		for _, fd := range pending {
			_ = unix.Close(fd)
		}
	}()
	// given: pids counted unconfirmed (lineage unreadable, signal refused),
	// each counted once and never listed again, so a count is processes, not
	// scan rounds. Skipping a reused pid here hides nothing: any entry has
	// already made the run unconfirmed. Dead survivors need no entry: the
	// scan skips an exited process.
	given := map[int]bool{}
	giveUp := func(pid int, why string) {
		given[pid] = true
		out.unconfirmed++
		// Ownership of an unreadable process is unknown, so it is named by
		// pid only: its command line may be another user's.
		out.names = append(out.names, fmt.Sprintf("pid %d [%s]", pid, why))
	}
	settled := false
	countErr := ""
	var scanErr error
	for time.Now().Before(deadline) {
		if len(pending) == 0 {
			// With no fork count the scan still kills what it can see; it
			// just can never settle.
			before, _, ferr := forks()
			if ferr != nil && countErr == "" {
				countErr = ferr.Error()
				out.names = append(out.names, "lineage fork count unreadable: "+countErr)
			}
			if scanErr != nil {
				break // what the failed scan found has been killed and waited for
			}
			fresh, unreadable, err := scanLineageSurvivors(self, lineage, given)
			switch {
			case err == nil:
			case len(fresh) > 0 && (errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE)):
				// Out of descriptors on a large pool: kill this batch, which
				// frees them, and list again. The relisting has to settle on
				// its own, so the failed scan proves nothing either way.
			default:
				// Kill what it found before the failure, then stop: the
				// listing was not complete, so it never settles.
				scanErr = err
				out.names = append(out.names, "process scan failed: "+err.Error())
			}
			for pid := range unreadable {
				giveUp(pid, "lineage unreadable")
			}
			for pid, fd := range fresh {
				name := describe(pid)
				switch err := pidfdSendSignal(fd, unix.SIGKILL, nil, 0); {
				case errors.Is(err, unix.ESRCH):
					_ = unix.Close(fd) // exited before the signal: not a kill
					continue
				case err != nil:
					_ = unix.Close(fd)
					giveUp(pid, "kill refused: "+err.Error())
					continue
				}
				out.names = append(out.names, name)
				pending[pid] = fd
			}
			if len(fresh) == 0 && len(unreadable) == 0 {
				if ferr != nil || scanErr != nil {
					break
				}
				after, unmarked, err := forks()
				if err != nil {
					out.names = append(out.names, "lineage fork count unreadable: "+err.Error())
					break
				}
				if after == before {
					if unmarked > 0 {
						out.names = append(out.names, fmt.Sprintf("%d lineage fork(s) whose child the kernel could not mark", unmarked))
						incomplete = true
					}
					settled = true
					break
				}
				continue // a lineage fork during the scan: list again
			}
		}
		for pid, fd := range pending {
			if pidfdExited(fd, deadline) {
				out.killed++
				_ = unix.Close(fd)
				delete(pending, pid)
			}
		}
	}
	out.unconfirmed += uint64(len(pending))
	if !settled || incomplete {
		out.unconfirmed++
	}
	sort.Strings(out.names)
	return out
}

// scanLineageSurvivors lists the live processes, other than cilock and those
// in skip, that carry the build's lineage. Each is returned with a pidfd
// opened before its lineage was read. A process whose lineage could not be
// read is returned in unreadable. A process gone or exited mid-scan is
// skipped: pidfd_open answers ESRCH once its number is free, and EINVAL while
// the number names no process but is still held, as the process group or
// session of processes that outlived their leader. A pidfd open that fails
// for any other reason (a seccomp profile denying pidfd_open, the descriptor
// limit) fails the scan, so it is never read as "none left", and returns what
// it found up to then with the error.
func scanLineageSurvivors(self int, lineage func(int) (bool, error), skip map[int]bool) (fresh map[int]int, unreadable map[int]bool, err error) {
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, nil, err
	}
	fresh, unreadable = map[int]int{}, map[int]bool{}
	fail := func(err error) (map[int]int, map[int]bool, error) {
		return fresh, unreadable, err
	}
	for _, e := range ents {
		pid, perr := strconv.Atoi(e.Name())
		if perr != nil || pid == self || skip[pid] {
			continue
		}
		fd, oerr := pidfdOpen(pid, 0)
		switch {
		case errors.Is(oerr, unix.ESRCH):
			continue // gone
		case errors.Is(oerr, unix.EINVAL):
			// With flags 0 and a positive pid, the kernel answers EINVAL when
			// no thread group has this number now: the process exited after
			// the listing, and what still holds the number (its group's or
			// session's members, or another process's thread) is listed
			// under its own. A seccomp profile can answer EINVAL too, so the
			// skip holds only once /proc shows no thread group leader there.
			if lerr := notALeader(pid); lerr != nil {
				return fail(fmt.Errorf("pidfd_open %d: %w (%v)", pid, oerr, lerr))
			}
			continue
		case oerr != nil:
			return fail(fmt.Errorf("pidfd_open %d: %w", pid, oerr))
		}
		if pidfdExited(fd, time.Time{}) {
			_ = unix.Close(fd) // already dead: nothing left to act
			continue
		}
		has, lerr := lineage(fd)
		switch {
		case lerr != nil:
			if !pidfdExited(fd, time.Time{}) {
				unreadable[pid] = true
			}
			_ = unix.Close(fd)
			continue
		case !has:
			_ = unix.Close(fd)
			continue
		}
		fresh[pid] = fd
	}
	return fresh, unreadable, nil
}

// notALeader is nil when /proc shows that pid names no live thread group
// leader: the entry is gone, or its Tgid is another number (pid is now some
// process's thread). Otherwise it says why the pid may still be a process.
func notALeader(pid int) error {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Tgid:"); ok {
			if strings.TrimSpace(v) != strconv.Itoa(pid) {
				return nil
			}
			return errors.New("it is still a thread group leader")
		}
	}
	return errors.New("its status names no Tgid")
}

// procListingComplete reports why /proc may not list every live process of
// cilock's pid namespace, or nil when it does. A procfs of another pid
// namespace names other processes. One mounted hidepid=invisible (2) or
// ptraceable (4) lists only the processes the kernel lets cilock ptrace-read,
// which an LSM can narrow whatever capabilities cilock holds, so it is never
// taken as complete. A variable for tests.
var procListingComplete = func() error {
	self, err := os.Readlink(filepath.Join(procRoot, "self"))
	if err != nil {
		return err
	}
	if self != strconv.Itoa(os.Getpid()) {
		return fmt.Errorf("%s is the procfs of another pid namespace (self is %q)", procRoot, self)
	}
	hide, err := procHidepid(procRoot)
	if err != nil {
		return err
	}
	switch hide {
	case "", "0", "off", "1", "noaccess":
		return nil
	}
	return fmt.Errorf("%s is mounted hidepid=%s, which lists only the processes cilock may ptrace-read", procRoot, hide)
}

// procHidepid is the hidepid option of the procfs mounted at dir, "" when it
// has none, from /proc/self/mountinfo (the last mount at dir is the one seen).
// A dir with no mount, or whose mount is not a procfs, is an error.
func procHidepid(dir string) (string, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	fstype, hide := "", ""
	for _, line := range strings.Split(string(b), "\n") {
		pre, post, ok := strings.Cut(line, " - ")
		f, g := strings.Fields(pre), strings.Fields(post)
		if !ok || len(f) < 5 || len(g) < 3 || f[4] != dir {
			continue
		}
		fstype, hide = g[0], ""
		for _, o := range strings.Split(g[2], ",") {
			if v, ok := strings.CutPrefix(o, "hidepid="); ok {
				hide = v
			}
		}
	}
	switch fstype {
	case "proc":
		return hide, nil
	case "":
		return "", fmt.Errorf("no mount at %s in mountinfo", dir)
	default:
		return "", fmt.Errorf("%s is a %s mount, not a procfs", dir, fstype)
	}
}

// pidfdExited waits until deadline (a zero deadline: not at all) for the
// process behind fd to exit. A pidfd polls readable once its process has
// exited, zombie or reaped.
func pidfdExited(fd int, deadline time.Time) bool {
	ms := 0
	if !deadline.IsZero() {
		ms = int(min(time.Until(deadline), 10*time.Millisecond) / time.Millisecond)
		ms = max(ms, 0)
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}} //nolint:gosec // G115: an fd
	n, err := unix.Poll(fds, ms)
	if errors.Is(err, unix.EINTR) {
		return false
	}
	return err == nil && n > 0 && fds[0].Revents&unix.POLLIN != 0
}

// reportEBPFSurvivors writes the kill notice to stderr, as killSurvivors does
// for ptrace.
func reportEBPFSurvivors(k ebpfSurvivorKill) {
	if k.killed == 0 && k.unconfirmed == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "cilock-trace: killed %d process(es) the traced command left running, so none acts after "+
		"the trace (diagnostics.ebpfDescendantsKilled): %s\n", k.killed, strings.Join(k.names, "; "))
	if k.unconfirmed > 0 {
		fmt.Fprintf(os.Stderr, "cilock-trace: %d process(es) the command left running could not be confirmed dead "+
			"or checked; recorded as coverage gap %q\n", k.unconfirmed, GapDescendantsUnconfirmed)
	}
}

// killEBPFSurvivors runs the kill for this trace and records its counts. With
// no lineage reader (no fork hook that carries lineage attached) the build's
// processes cannot be told apart, so nothing is killed and the run carries
// the unconfirmed gap.
func (r *CommandRun) killEBPFSurvivors(consumer *ebpf.Consumer) {
	l := consumer.TakeLineage()
	if l == nil {
		fmt.Fprintf(os.Stderr, "cilock-trace: no fork-lineage hook attached, so processes the command left running "+
			"could not be found or killed; recorded as coverage gap %q\n", GapDescendantsUnconfirmed)
		r.ebpfDescendantsUnconfirmed = 1
		return
	}
	defer l.Close()
	k := killEBPFSurvivors(l.Of, consumer.LineageForks, time.Now().Add(tracerDrainBound))
	reportEBPFSurvivors(k)
	r.ebpfDescendantsKilled, r.ebpfDescendantsUnconfirmed = k.killed, k.unconfirmed
}
