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
	"os"
	"strings"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// enableBPFRunStats turns on BPF run-time stats for the trace when the
// operator asked for the overhead detail. Called before the programs load.
func (r *CommandRun) enableBPFRunStats() {
	if !overheadStatsRequested() || r.bpfRunStats != nil {
		return
	}
	raw, _ := os.ReadFile("/proc/sys/kernel/bpf_stats_enabled")
	r.bpfStatsWereOn = strings.TrimSpace(string(raw)) == "1"
	closer, err := ebpf.EnableRunStats()
	if err != nil {
		r.bpfRunStatsErr = err
		return
	}
	r.bpfRunStats = closer
}

// collectBPFRunStats reads the programs' run time into the overhead clock,
// then turns the stats off. Must run before the consumer closes.
func (r *CommandRun) collectBPFRunStats(c *ebpf.Consumer) {
	if !overheadStatsRequested() {
		return
	}
	defer r.closeBPFRunStats()
	if r.bpfRunStats == nil {
		reason := "run stats not enabled"
		if r.bpfRunStatsErr != nil {
			reason = "enable stats: " + r.bpfRunStatsErr.Error()
		}
		r.overhead.bpf = &BPFOverhead{Status: OverheadNotMeasured, Reason: reason}
		return
	}
	stats, failed := c.ProgramRunStats()
	runs := make(map[string]programRun, len(stats))
	for name, st := range stats {
		runs[name] = programRun{runtime: st.Runtime, count: st.RunCount}
	}
	r.overhead.bpf = bpfOverhead(runs, failed, r.bpfStatsWereOn)
}
