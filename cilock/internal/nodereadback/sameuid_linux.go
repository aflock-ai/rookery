// Copyright 2026 TestifySec, Inc.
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

package nodereadback

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"golang.org/x/sys/unix"
)

// procRoot and procMountinfo are /proc and this process's mount table; a
// test points them at a fake tree.
var (
	procRoot      = "/proc"
	procMountinfo = "/proc/self/mountinfo"
)

// Values of coverage.same_uid_outside_unit. NoneAtLaunch means no other
// process with this uid at launch time (a scan proved complete). It is a
// point-in-time observation, not exclusivity for the session: a process of
// the uid can still start after the scans.
const (
	NoneAtLaunch = "none-at-launch"
	Present      = "present"
	Unknown      = "unknown"
)

// initPIDNS is the init PID namespace's fixed inode (PROC_PID_INIT_INO).
const initPIDNS = "pid:[4026531836]"

// maxScans bounds how many passes the scan makes looking for two
// consecutive ones that list the same threads.
const maxScans = 4

// Bounds on catchUp: the time from a pass's first counter read to its last
// (maxCounterPass), the catch-up rounds after one pass, and the pids one
// round may probe. Variables so a test can reach each bound.
var (
	maxCounterPass = time.Second
	maxCatchUp     = 8
	maxCatchUpPIDs = int64(1 << 16)
)

// afterList runs after each pass lists /proc, afterScan after its last read,
// and afterProbe after each catch-up round probes its pids; a test uses them
// to fork, exit or publish a task mid-scan.
var (
	afterList  = func(int) {}
	afterScan  = func(int) {}
	afterProbe = func(int) {}
)

// SameUIDOutsideUnit scans every thread on the host for one running as uid
// (in any of its real, effective, saved or filesystem ids) whose cgroup is not
// the unit's or below it. Such a thread could reach the agent's files and
// session key, so the receipt may not claim the uid is exclusive. It answers
// none only from a scan that could see every process: the /proc it reads must
// be the init PID namespace's (hostPIDNS), /proc must be mounted
// with no hidepid restriction, and PID 1 must be readable. A process or thread
// is skipped as exited only when its own directory is absent; one scan can
// therefore miss a child forked by a process that then exits, so the answer is
// none only from a pass whose newly allocated pids catchUp has read, or when
// two consecutive scans list the same threads, within maxScans passes. A
// failed read under a directory that is still there is never taken for an
// exit: it is unknown, or present when the process's own status and cgroup
// show the uid outside the unit. A process the scan already read that gains
// the uid afterwards (setuid with CAP_SETUID, or exec of a set-user-ID file
// the uid owns) takes no new pid and is not seen; like a process started
// after the scan, it is outside this point-in-time answer.
func SameUIDOutsideUnit(uid int, unitCgroup string) string {
	if !path.IsAbs(unitCgroup) || path.Clean(unitCgroup) != unitCgroup || !hostPIDNS() || !fullView() {
		return Unknown
	}
	var prev []string
	for pass := range maxScans {
		before, start := lastPID(), time.Now()
		verdict, seen := scan(pass, uid, unitCgroup)
		if verdict != NoneAtLaunch {
			return verdict
		}
		afterScan(pass)
		if v := catchUp(before, start, seen, uid, unitCgroup); v != Unknown {
			return v
		}
		if pass > 0 && slices.Equal(prev, seen) {
			return NoneAtLaunch
		}
		prev = seen
	}
	return Unknown
}

// minCounterPIDMax is the smallest pid_max under which ns_last_pid is
// trusted: 2^22, what systemd sets. A full cycle of pids within
// maxCounterPass would need over four million allocations a second.
const minCounterPIDMax = 1 << 22

// reservedPIDs is where pid allocation restarts after reaching pid_max
// (RESERVED_PIDS in kernel/pid.c).
const reservedPIDs = 300

// lastPID reads ns_last_pid, the last pid the reader's PID namespace (the
// init namespace, by hostPIDNS) allocated to any process or thread; -1 when
// it cannot be read.
func lastPID() int64 {
	return sysctlInt("ns_last_pid")
}

func sysctlInt(name string) int64 {
	b, err := os.ReadFile(procRoot + "/sys/kernel/" + name) // #nosec G304 -- /proc/sys/kernel, or a test's fake
	if err != nil {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// catchUp reports whether a pass that saw no thread of the uid outside the
// unit missed none. A thread the pass could have missed is one not yet in
// /proc when the pass listed its process. Such a thread either took its pid
// after the pass read ns_last_pid (from), or took it before but was not yet
// published: the kernel advances the counter when it allocates a pid, and the
// task shows in /proc only when fork attaches it.
//
// catchUp keeps the set of thread ids actually read. Each round reads every
// pid allocated since the last counter read directly at /proc/<n> (a thread id
// answers there as well as a process); one not there yet stays unread. It then
// lists /proc and every process's task/ again and reads every thread not yet
// read: a thread published late, whether a new process or a sibling in a
// process the pass already read. A thread that exited is skipped; any child
// it left took a later pid or is published later, and a later round reads it.
// The answer is none only after a round that saw no pid allocated from its
// start to its end, found no late thread, and ended inside maxCounterPass. A
// fork that stays allocated but unpublished through the pass and every round
// is not seen; the kernel gives an unprivileged reader no barrier for it, and
// the two-scan proof below rests on the same assumption over one pass. (A
// task/ listing too long for one getdents resumes by position once its
// last-returned thread exits, and can skip a sibling; both proofs share that
// limit.)
//
// It is unknown when the counter could not be read, pid_max is small enough
// for a full cycle back to the same value, a round would probe more than
// maxCatchUpPIDs pids, no round came to rest within maxCatchUp, or the time
// from the pass's start reached maxCounterPass; and present when a thread
// read runs as uid outside the unit (#15252).
func catchUp(from int64, start time.Time, listed []string, uid int, unitCgroup string) string {
	pidMax := sysctlInt("pid_max")
	if from < 0 || pidMax < minCounterPIDMax {
		return Unknown
	}
	read := make(map[string]bool, len(listed))
	for _, entry := range listed {
		if _, tid, ok := strings.Cut(entry, "/"); ok {
			read[tid] = true
		}
	}
	for round := range maxCatchUp {
		to := lastPID()
		if to < 0 || time.Since(start) >= maxCounterPass {
			return Unknown
		}
		if v := probeAllocated(from, to, pidMax, read, uid, unitCgroup); v != NoneAtLaunch {
			return v
		}
		v, late := probeLate(read, to, pidMax, uid, unitCgroup)
		if v != NoneAtLaunch {
			return v
		}
		afterProbe(round)
		// None means none observed, modulo forks in flight: a pid allocated
		// but not yet attached to its task is absent from /proc (and even
		// pidfd_open can answer ESRCH for it inside alloc_pid), so a fork
		// that stays in flight through the pass and every round is not seen.
		// The two-scan proof has the same residual. A host forking through
		// every round never rests here and stays unknown.
		if !late && to == from && lastPID() == to && time.Since(start) < maxCounterPass {
			return NoneAtLaunch
		}
		from = to
	}
	return Unknown
}

// probeAllocated reads every pid allocated after from up to to, wrapping at
// pid_max, directly at /proc/<n>, adding each one read to read. It is unknown
// past maxCatchUpPIDs pids.
func probeAllocated(from, to, pidMax int64, read map[string]bool, uid int, unitCgroup string) string {
	var probed int64
	for p := from; p != to; {
		if p++; p >= pidMax {
			p = reservedPIDs
		}
		if probed++; probed > maxCatchUpPIDs {
			return Unknown
		}
		name := strconv.FormatInt(p, 10)
		dir := procRoot + "/" + name
		outside, err := threadOutside(dir, uid, unitCgroup)
		if err == nil {
			read[name] = true
		}
		if v := verdictOf(dir, outside, err); v != NoneAtLaunch {
			return v
		}
	}
	return NoneAtLaunch
}

// probeLate lists /proc and every process's task/ again and reads each thread
// not in read, reporting whether there was one. A thread whose id was
// allocated after to is the next round's to probe, not late: counting it
// would keep a host that forks steadily from ever resting.
func probeLate(read map[string]bool, to, pidMax int64, uid int, unitCgroup string) (string, bool) {
	pids, err := numbered(procRoot)
	if err != nil {
		return Unknown, false
	}
	late := false
	for _, pid := range pids {
		tids, err := numbered(procRoot + "/" + pid + "/task")
		switch {
		case err != nil && absent(procRoot+"/"+pid):
			continue
		case err != nil:
			return Unknown, late
		}
		for _, tid := range tids {
			if read[tid] || allocatedAfter(tid, to, pidMax) {
				continue
			}
			read[tid], late = true, true
			dir := procRoot + "/" + pid + "/task/" + tid
			outside, err := threadOutside(dir, uid, unitCgroup)
			if v := verdictOf(dir, outside, err); v != NoneAtLaunch {
				return v, late
			}
		}
	}
	return NoneAtLaunch, late
}

// allocatedAfter reports whether thread id tid lies in the next maxCatchUpPIDs
// pids after to, counting through the wrap at pid_max: allocated after the
// round read the counter. A task listed by the pass with an id in that range
// is already in read; the pid_max and time bounds rule out one from a full
// cycle earlier.
func allocatedAfter(tid string, to, pidMax int64) bool {
	n, err := strconv.ParseInt(tid, 10, 64)
	if err != nil {
		return false
	}
	d := n - to
	if d <= 0 {
		d += pidMax - reservedPIDs
	}
	return d > 0 && d <= maxCatchUpPIDs
}

// verdictOf is one probed task's answer: a task whose directory is gone
// exited and settles nothing (none), a failed read under a live directory is
// unknown, and a task of the uid outside the unit is present.
func verdictOf(dir string, outside bool, err error) string {
	switch {
	case err != nil && absent(dir):
		return NoneAtLaunch
	case err != nil:
		return Unknown
	case outside:
		return Present
	}
	return NoneAtLaunch
}

// scan makes one pass over /proc and returns its verdict with every pid and
// pid/tid it listed, sorted, so two passes can be compared.
func scan(pass, uid int, unitCgroup string) (string, []string) {
	pids, err := numbered(procRoot)
	if err != nil {
		return Unknown, nil
	}
	afterList(pass)
	var seen []string
	for _, pid := range pids {
		seen = append(seen, pid)
		dir := procRoot + "/" + pid
		outside, tids, err := processOutside(dir, uid, unitCgroup)
		for _, tid := range tids {
			seen = append(seen, pid+"/"+tid)
		}
		switch {
		case err != nil && absent(dir):
			continue // the whole process exited between the listing and the read
		case err != nil:
			// /proc/<pid> is still there, so something under it could not be
			// read: an exited leader whose workers live on loses task/. Only
			// the process's own status and cgroup can still answer present.
			if leaderOutside(dir, uid, unitCgroup) {
				return Present, nil
			}
			return Unknown, nil
		case outside:
			return Present, nil
		}
	}
	slices.Sort(seen)
	return NoneAtLaunch, seen
}

// hostPIDNS reports whether the /proc in view is the init PID namespace's. A
// /proc for a private namespace can be hidepid=0 with a readable PID 1 and
// still hide every host process.
//
// It reads only this process's own link, through that /proc's self entry.
// self resolves only in a /proc whose namespace gives this process a pid, and
// a process in the init namespace has a pid in no other, so a self link that
// resolves to the init namespace proves the /proc is the host's. PID 1's own
// ns/pid link would say nothing more, and the kernel answers a readlink of it
// only to a reader with ptrace read access to PID 1: the node serves as an
// unprivileged account, which gets EACCES, so reading it made every launch
// unknown (#15246).
func hostPIDNS() bool {
	l, err := os.Readlink(procRoot + "/self/ns/pid")
	return err == nil && l == initPIDNS
}

// fullView reports whether this process can see every other process: /proc
// is mounted with hidepid off (absent, 0 or "off"), and PID 1 is readable.
// hidepid hides processes even from a reader that can see PID 1, so the
// mount option is the check; PID 1 only confirms the view is live.
func fullView() bool { return mountView() == nodeevidence.ProcViewFull }

// ProcView names what this process sees of /proc: ProcViewFull when a scan
// it runs could answer none-at-launch, else the first reason it could not,
// checked in the order SameUIDOutsideUnit checks them. cilockd reports it on
// node.status so doctor learns the serving account's view, not root's.
func ProcView() string {
	if !hostPIDNS() {
		return nodeevidence.ProcViewPrivatePIDNamespace
	}
	return mountView()
}

func mountView() string {
	b, err := os.ReadFile(procMountinfo) // #nosec G304 -- /proc/self/mountinfo, or a test's fake
	if err != nil {
		return nodeevidence.ProcViewMountinfoUnreadable
	}
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		pre, post, ok := strings.Cut(line, " - ")
		f, g := strings.Fields(pre), strings.Fields(post)
		if !ok || len(f) < 5 || f[4] != procRoot || len(g) < 3 || g[0] != "proc" {
			continue
		}
		found = true // the last /proc mount is the one in view; each must be open
		for _, opt := range strings.Split(g[2], ",") {
			if v, ok := strings.CutPrefix(opt, "hidepid="); ok && v != "0" && v != "off" {
				return nodeevidence.ProcViewHidepid
			}
		}
	}
	if !found {
		return nodeevidence.ProcViewNoProcMount
	}
	if _, err = os.Stat(procRoot + "/1/status"); err != nil {
		return nodeevidence.ProcViewPID1Unreadable
	}
	return nodeevidence.ProcViewFull
}

// processOutside reports whether any thread of the process at dir runs as
// uid outside unitCgroup, with the thread ids it listed. Threads can hold
// credentials their leader does not, so each one under task/ is read.
func processOutside(dir string, uid int, unitCgroup string) (bool, []string, error) {
	tids, err := numbered(dir + "/task")
	if err != nil {
		return false, nil, err
	}
	for _, tid := range tids {
		t := dir + "/task/" + tid
		outside, err := threadOutside(t, uid, unitCgroup)
		switch {
		case err != nil && absent(t):
			continue // the thread exited
		case err != nil || outside:
			return outside, tids, err
		}
	}
	return false, tids, nil
}

// leaderOutside reports whether the process directory's own status and
// cgroup show uid outside unitCgroup. Any read that fails, or a status
// without the uid, is false: the caller then answers unknown.
func leaderOutside(dir string, uid int, unitCgroup string) bool {
	outside, err := threadOutside(dir, uid, unitCgroup)
	return err == nil && outside
}

// threadOutside reads one thread's status and cgroup through one handle.
func threadOutside(dir string, uid int, unitCgroup string) (bool, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	st, err := readAt(fd, "status")
	if err != nil {
		return false, err
	}
	ids, err := uidsOf(st)
	if err != nil || !hasID(ids, uid) {
		return false, err
	}
	cg, err := readAt(fd, "cgroup")
	if err != nil {
		return false, err
	}
	p, err := ParseCgroup(cg)
	if err != nil {
		return false, err
	}
	return p != unitCgroup && !strings.HasPrefix(p, unitCgroup+"/"), nil
}

func hasID(ids [4]uint64, uid int) bool {
	for _, id := range ids {
		if id == uint64(uid) { // #nosec G115 -- a uid is non-negative
			return true
		}
	}
	return false
}

// numbered lists the numeric entries of dir.
func numbered(dir string) ([]string, error) {
	d, err := os.Open(dir) // #nosec G304 -- a /proc directory, or a test's fake
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(-1)
	_ = d.Close()
	out := names[:0]
	for _, n := range names {
		if v, perr := strconv.Atoi(n); perr == nil && v > 0 {
			out = append(out, n)
		}
	}
	return out, err
}

// absent reports whether path itself no longer exists, the only proof that
// the process or thread it names exited. Any other result, including a path
// that exists but whose contents cannot be read, is not an exit.
func absent(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, fs.ErrNotExist)
}

// uidsOf reads the four ids of the Uid line, refusing a status without one.
func uidsOf(status []byte) ([4]uint64, error) {
	var ids [4]uint64
	for _, line := range strings.Split(string(status), "\n") {
		val, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		f := strings.Fields(val)
		if len(f) != 4 {
			return ids, errors.New("status: Uid wants four ids")
		}
		for i := range f {
			var err error
			if ids[i], err = strconv.ParseUint(f[i], 10, 32); err != nil {
				return ids, err
			}
		}
		return ids, nil
	}
	return ids, errors.New("status: no Uid line")
}
