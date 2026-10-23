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

	"golang.org/x/sys/unix"
)

// procRoot and procMountinfo are /proc and this process's mount table; a
// test points them at a fake tree.
var (
	procRoot      = "/proc"
	procMountinfo = "/proc/self/mountinfo"
)

// Values of coverage.same_uid_outside_unit. NoneAtLaunch means no other
// process with this uid at launch time (two stable scans). It is a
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

// afterList runs after each pass lists /proc; a test uses it to fork or
// exit a process between scans.
var afterList = func(int) {}

// SameUIDOutsideUnit scans every thread on the host for one running as uid
// (in any of its real, effective, saved or filesystem ids) whose cgroup is not
// the unit's or below it. Such a thread could reach the agent's files and
// session key, so the receipt may not claim the uid is exclusive. It answers
// none only from a scan that could see every process: the /proc it reads must
// be the init PID namespace's (hostPIDNS), /proc must be mounted
// with no hidepid restriction, and PID 1 must be readable. A process or thread
// is skipped as exited only when its own directory is absent; one scan can
// therefore miss a child forked by a process that then exits, so the answer is
// none only when two consecutive scans list the same threads, within maxScans
// passes. A failed read under a directory that is still there is never taken
// for an exit: it is unknown, or present when the process's own status and
// cgroup show the uid outside the unit.
func SameUIDOutsideUnit(uid int, unitCgroup string) string {
	if !path.IsAbs(unitCgroup) || path.Clean(unitCgroup) != unitCgroup || !hostPIDNS() || !fullView() {
		return Unknown
	}
	var prev []string
	for pass := range maxScans {
		verdict, seen := scan(pass, uid, unitCgroup)
		if verdict != NoneAtLaunch {
			return verdict
		}
		if pass > 0 && slices.Equal(prev, seen) {
			return NoneAtLaunch
		}
		prev = seen
	}
	return Unknown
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
func fullView() bool {
	b, err := os.ReadFile(procMountinfo) // #nosec G304 -- /proc/self/mountinfo, or a test's fake
	if err != nil {
		return false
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
				return false
			}
		}
	}
	_, err = os.Stat(procRoot + "/1/status")
	return found && err == nil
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
