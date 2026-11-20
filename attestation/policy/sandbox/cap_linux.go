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

package sandbox

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// cgroupBaseOverride is set by tests that run inside a delegated scope.
var cgroupBaseOverride string

const cgroupRoot = "/sys/fs/cgroup"

// cgroupCap is a sub-cgroup (cgroup v2) with memory.max set to the cap. The
// kernel enforces it for the child and every descendant, including ones that
// setsid or reparent, which polling cannot promise.
type cgroupCap struct {
	dir string
	fd  *os.File
}

// prepareCap puts the child, when this process may create a memory-limited sub-cgroup, in that cgroup (atomically, via
// CLONE_INTO_CGROUP). It returns nil when it cannot: the caller then polls.
// The child is deliberately NOT a process-group leader: the commandrun
// fanotify gate takes any group-leader child of cilock for the build
// (plugins/attestors/commandrun/group_leader_invariant_test.go), so descendants
// are found by walking parent links instead.
//
// Delegation is the catch. A container usually mounts /sys/fs/cgroup read-only
// and its own cgroup holds processes, so the memory controller cannot be
// enabled for children ("no internal processes" rule): judge-api pods poll.
// systemd units with Delegate=yes, and cilock on a dev or CI host, can use the
// cgroup.
func prepareCap(cmd *exec.Cmd, cfg Config) *cgroupCap {
	if cfg.ForcePolling {
		return nil
	}
	cg, err := newCgroup(cgroupBaseOverride, cfg.Cap)
	if err != nil {
		cfg.Logf("sandbox: no delegated cgroup (%v); polling /proc and SIGKILL instead", err)
		return nil
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.fd.Fd())}
	return cg
}

func ownCgroupDir() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			return filepath.Join(cgroupRoot, rest), nil
		}
	}
	return "", fmt.Errorf("no cgroup v2 entry in /proc/self/cgroup")
}

// newCgroup creates the sub-cgroup under base, or under this process's own
// cgroup when base is empty.
func newCgroup(base string, limit uint64) (*cgroupCap, error) {
	if base == "" {
		var err error
		if base, err = ownCgroupDir(); err != nil {
			return nil, err
		}
	}
	// Best effort: enable the controller for children. Fails with EBUSY when
	// this cgroup holds processes, which is the common container case.
	_ = writeCtl(filepath.Join(base, "cgroup.subtree_control"), []byte("+memory"))
	var r [6]byte
	_, _ = rand.Read(r[:])
	dir := filepath.Join(base, "rookery-sbx-"+hex.EncodeToString(r[:]))
	if err := mkdirCtl(dir); err != nil {
		return nil, err
	}
	fail := func(err error) (*cgroupCap, error) { _ = os.Remove(dir); return nil, err }
	// memory.max is the proof the controller is on in the new cgroup.
	if err := writeCtl(filepath.Join(dir, "memory.max"), []byte(strconv.FormatUint(limit, 10))); err != nil {
		return fail(fmt.Errorf("memory.max: %w", err))
	}
	// No swap escape, and one OOM kill takes the whole group.
	_ = writeCtl(filepath.Join(dir, "memory.swap.max"), []byte("0"))
	if err := writeCtl(filepath.Join(dir, "memory.oom.group"), []byte("1")); err != nil {
		return fail(fmt.Errorf("memory.oom.group: %w", err))
	}
	fd, err := openCtl(dir)
	if err != nil {
		return fail(err)
	}
	return &cgroupCap{dir: dir, fd: fd}, nil
}

func (c *cgroupCap) read(name string) string {
	b, _ := readCtl(filepath.Join(c.dir, name))
	return strings.TrimSpace(string(b))
}

// oomKilled reports a kernel OOM kill inside the cgroup.
func (c *cgroupCap) oomKilled() bool {
	for _, l := range strings.Split(c.read("memory.events"), "\n") {
		if k, v, ok := strings.Cut(l, " "); ok && (k == "oom_kill" || k == "oom_group_kill") && v != "0" {
			return true
		}
	}
	return false
}

// peak is memory.peak (kernel 5.19+), else 0.
func (c *cgroupCap) peak() uint64 {
	n, _ := strconv.ParseUint(c.read("memory.peak"), 10, 64)
	return n
}

func (c *cgroupCap) kill() { _ = writeCtl(filepath.Join(c.dir, "cgroup.kill"), []byte("1")) }

func (c *cgroupCap) cleanup() {
	c.kill()
	_ = c.fd.Close()
	_ = os.Remove(c.dir) // fails while a process lingers; the kernel frees it once empty
}

type procEnt struct {
	pid, ppid, pgrp int
	rss             uint64
}

func snapshot() ([]procEnt, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var all []procEnt
	page := uint64(max(os.Getpagesize(), 1)) //nolint:gosec // page size is positive
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue // exited between ReadDir and here
		}
		i := bytes.LastIndexByte(b, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(string(b[i+1:]))
		if len(f) < 22 {
			continue
		}
		ppid, _ := strconv.Atoi(f[1])
		pgrp, _ := strconv.Atoi(f[2])
		rss, _ := strconv.ParseInt(f[21], 10, 64)
		all = append(all, procEnt{pid, ppid, pgrp, clampMul(rss, page)})
	}
	return all, nil
}

// members returns root, its process group, and every descendant of either
// (a child that setsid()s is still found through its parent).
func members(all []procEnt, root int) map[int]procEnt {
	in := map[int]bool{root: true}
	for changed := true; changed; {
		changed = false
		for _, p := range all {
			if !in[p.pid] && (in[p.ppid] || p.pgrp == root) {
				in[p.pid], changed = true, true
			}
		}
	}
	out := map[int]procEnt{}
	for _, p := range all {
		if in[p.pid] {
			out[p.pid] = p
		}
	}
	return out
}

// groupRSS sums resident bytes over members(root).
func groupRSS(root int) (uint64, error) {
	all, err := snapshot()
	if err != nil {
		return 0, err
	}
	m := members(all, root)
	if _, ok := m[root]; !ok {
		return 0, fmt.Errorf("pid %d not found", root)
	}
	var total uint64
	for _, p := range m {
		total += p.rss
	}
	return total, nil
}

// treePids lists members(root) for the kill sweep.
func treePids(root int) []int {
	all, err := snapshot()
	if err != nil {
		return nil
	}
	var out []int
	for pid := range members(all, root) {
		out = append(out, pid)
	}
	return out
}

// The cgroup control files are kernel interfaces under a path this package
// builds from /proc/self/cgroup and a random suffix, never from policy or
// evidence input; their modes are fixed by the kernel.

func writeCtl(path string, val []byte) error {
	return os.WriteFile(path, val, 0o644) //nolint:gosec // cgroupfs control file
}

func mkdirCtl(path string) error {
	return os.Mkdir(path, 0o755) //nolint:gosec // cgroupfs directory
}

func readCtl(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec // the sandbox's own cgroup directory
}

func openCtl(path string) (*os.File, error) {
	return os.Open(path) //nolint:gosec // the sandbox's own cgroup directory
}

func clampMul(n int64, page uint64) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n) * page //nolint:gosec // checked non-negative
}

// fastRSS reads the child's own resident size from /proc/<pid>/statm.
func fastRSS(pid int) (uint64, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/statm") //nolint:gosec // pid is our own child
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0, fmt.Errorf("short statm")
	}
	n, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return 0, err
	}
	return clampMul(n, uint64(max(os.Getpagesize(), 1))), nil //nolint:gosec // page size is positive
}
