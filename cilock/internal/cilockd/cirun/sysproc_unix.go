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

//go:build unix

package cirun

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// setProcessGroup starts cilock run as the leader of a session of its own
// and, on the deadline, kills every process group its descendants started
// (killTree), not only the one it leads: cilock run puts the build in a group
// of its own, and a timed-out build must not keep writing to the checkout.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		killTree(cmd.Process.Pid)
		return nil
	}
}

// killGroup kills what is left of the run after cilock run exited: a
// background process the command started would otherwise keep running under
// the daemon's user. The session outlives its leader, so the groups in it are
// still found.
func killGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		killTree(cmd.Process.Pid)
	}
}

// proc is what the cleanup reads of one process.
type proc struct{ ppid, pgid, sid int }

// maxStopPasses bounds the stop-and-reread loop: each pass stops every group
// it found, so a group appears in a later pass only if a process forked or
// moved between the read and the stop.
const maxStopPasses = 16

// killTree stops the run's groups, rereads the process table until no new
// group appears (a stopped process forks nothing and moves nowhere), then
// kills every group it stopped. A process that calls setsid() and whose
// parent already exited is reparented away from the run and is not found:
// this is best effort against a command that hides on purpose, which it can
// do as the same user from its own shell anyway.
func killTree(leader int) {
	self := syscall.Getpgrp()
	stopped := map[int]bool{}
	for pass := 0; pass < maxStopPasses; pass++ {
		added := false
		for _, g := range runGroups(leader, self, procTable()) {
			if !stopped[g] {
				stopped[g] = true
				added = true
				_ = syscall.Kill(-g, syscall.SIGSTOP)
			}
		}
		if !added {
			break
		}
	}
	for g := range stopped {
		_ = syscall.Kill(-g, syscall.SIGKILL)
	}
}

// runGroups is every process group the run reaches: the leader's own, the
// group of every process in the leader's session (cilock run's build, a group
// a test launcher started), and the group of every descendant of those, which
// covers a child that started a session of its own while its parent lived.
// Group 1 and the daemon's own group (self) are never returned.
func runGroups(leader, self int, table map[int]proc) []int {
	in := map[int]bool{}
	for pid, p := range table {
		if p.sid == leader {
			in[pid] = true
		}
	}
	for grew := true; grew; {
		grew = false
		for pid, p := range table {
			if !in[pid] && in[p.ppid] {
				in[pid] = true
				grew = true
			}
		}
	}
	groups := map[int]bool{leader: true}
	for pid := range in {
		groups[table[pid].pgid] = true
	}
	out := make([]int, 0, len(groups))
	for g := range groups {
		if g > 1 && g != self {
			out = append(out, g)
		}
	}
	return out
}

// openRegular opens p read-only, without following a final symlink and
// without blocking on a FIFO, and only if it is a regular file: the command
// under test can write the directory the collection is in.
func openRegular(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) // #nosec G304 -- the daemon's own outfile path
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}
