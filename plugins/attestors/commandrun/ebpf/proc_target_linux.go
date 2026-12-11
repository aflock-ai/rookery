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

package ebpf

import (
	"fmt"
	"os"

	"github.com/cilium/ebpf"
)

// ProcCapture reads the proc_stats counters and the rename probe's state.
// Call it after the ring is drained, before the programs detach.
func (c *Consumer) ProcCapture() ProcCapture {
	var p ProcCapture
	if c == nil {
		return p
	}
	if c.procStats == nil {
		p.Unread = procStatsMap + " map unavailable (object without proc records)"
		return p
	}
	sums, err := c.readProcStats()
	if err != nil {
		p.Unread = err.Error()
		fmt.Fprintf(os.Stderr, "cilock-ebpf: proc counters not read: %v\n", err)
		return p
	}
	p.Targets, p.Unresolved = sums[procStatTargets], sums[procStatUnresolved]
	p.TargetDrops = sums[procStatAttempts] - min(sums[procStatAttempts], p.Targets)
	p.Renames = sums[procStatRenames]
	p.RenameDrops = sums[procStatRenameTries] - min(sums[procStatRenameTries], p.Renames)
	m := c.ProbesMissed()
	p.Attempts = sums[procStatAttempts]
	p.TargetsObserved = procTargetsObserved(p.TargetDrops, c.witnessAttached, m)
	if c.procRenameHook && c.procRenameLink != nil {
		linkInfo := probeMissedFromLinkInfo()
		n, _, measured := linkMissed(c.procRenameLink, linkInfo)
		p.RenameMisses = n
		p.RenamesObserved = measured && n == 0 && p.RenameDrops == 0 && !kprobeSkipsUncounted(c.kernelPreempt, linkInfo)
	}
	return p
}

func (c *Consumer) readProcStats() ([procStatSlots]uint64, error) {
	var sums [procStatSlots]uint64
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return sums, fmt.Errorf("possible cpu: %w", err)
	}
	per := make([]uint64, ncpu)
	for slot := uint32(0); slot < procStatSlots; slot++ {
		c.mapCmd(func() { err = c.procStats.Lookup(&slot, &per) })
		if err != nil {
			return sums, fmt.Errorf("lookup %s[%d]: %w", procStatsMap, slot, err)
		}
		for _, v := range per {
			sums[slot] += v
		}
	}
	return sums, nil
}

// procTargetsObserved says no target record was lost on the way to the list. The
// open witness (vfs_open and finish_open, or their kprobe-session twins) sends
// one record per procfs pid file the kernel opened, from that struct file, so
// no count of opens is compared with anything. What can still lose a record is
// the ring refusing it, the witness not attached, or a witness run the kernel
// skipped (a missed or unmeasured probe run, or a kernel that does not count
// kprobe skips). A reader never needs this flag to place an open: an open with
// no record has no target and nothing is placed on it. The flag says the list
// has every record the kernel owed.
func procTargetsObserved(ringRefused uint64, witnessAttached bool, m ProbeMisses) bool {
	return ringRefused == 0 && witnessAttached && m.Missed == 0 && m.ReturnsUnmeasured == 0 && !m.KprobeSkipsUncounted
}
