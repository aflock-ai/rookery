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

//go:build darwin

package sandbox

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// No cgroups on macOS: polling only, over the child's process group.
type cgroupCap struct{}

func (*cgroupCap) oomKilled() bool { return false }
func (*cgroupCap) peak() uint64    { return 0 }
func (*cgroupCap) kill()           {}
func (*cgroupCap) cleanup()        {}

// The child is not a process-group leader (see cap_linux.go prepareCap), so
// descendants are found by walking parent links.
func prepareCap(*exec.Cmd, Config) *cgroupCap { return nil }

const (
	sysProcInfo       = 336 // SYS_proc_info
	procInfoPidRusage = 9   // PROC_INFO_CALL_PIDRUSAGE
	rusageInfoV2      = 2   // RUSAGE_INFO_V2
	physFootprintOff  = 72  // rusage_info_v2.ri_phys_footprint
	rusageBufSize     = 512
)

// footprint returns ri_phys_footprint, the figure jetsam charges (it counts
// compressed pages, which plain resident size does not).
func footprint(pid int) (uint64, error) {
	var buf [rusageBufSize]byte
	_, _, e := syscall.Syscall6(sysProcInfo, procInfoPidRusage, uintptr(pid), rusageInfoV2, 0,
		uintptr(unsafe.Pointer(&buf[0])), rusageBufSize) //nolint:gosec // proc_info(2) takes a raw buffer pointer; buf outlives the call
	if e != 0 {
		return 0, e
	}
	return *(*uint64)(unsafe.Pointer(&buf[physFootprintOff])), nil //nolint:gosec // fixed offset inside the 512 byte buffer the kernel just filled
}

func tree(root int) (map[int]bool, error) {
	kps, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	ppid := map[int]int{}
	pgrp := map[int]int{}
	for _, k := range kps {
		ppid[int(k.Proc.P_pid)] = int(k.Eproc.Ppid)
		pgrp[int(k.Proc.P_pid)] = int(k.Eproc.Pgid)
	}
	if _, ok := ppid[root]; !ok {
		return nil, fmt.Errorf("pid %d not found", root)
	}
	in := map[int]bool{root: true}
	for changed := true; changed; {
		changed = false
		for p := range ppid {
			if !in[p] && (in[ppid[p]] || pgrp[p] == root) {
				in[p], changed = true, true
			}
		}
	}
	return in, nil
}

// groupRSS sums the footprint of the child's process group and descendants.
func groupRSS(root int) (uint64, error) {
	in, err := tree(root)
	if err != nil {
		return 0, err
	}
	var total uint64
	for p := range in {
		if n, err := footprint(p); err == nil {
			total += n
		}
	}
	return total, nil
}

// treePids lists the child's group and descendants for the kill sweep.
func treePids(root int) []int {
	in, err := tree(root)
	if err != nil {
		return nil
	}
	var out []int
	for p := range in {
		out = append(out, p)
	}
	return out
}

// fastRSS is the child's own footprint.
func fastRSS(pid int) (uint64, error) { return footprint(pid) }
