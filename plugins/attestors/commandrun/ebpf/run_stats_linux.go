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
	"io"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// EnableRunStats turns on the kernel's run-time accounting of BPF programs
// (BPF_ENABLE_STATS, BPF_STATS_RUN_TIME, Linux 5.8) until the closer is
// closed. It is host-wide: every BPF program on the host pays two clock
// reads a run while it is held, which is why cilock asks for it only on
// request (CILOCK_TRACE_OVERHEAD_STATS).
func EnableRunStats() (io.Closer, error) {
	return ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
}

// ProgramRunStat is one program's accumulated kernel run time and run count.
type ProgramRunStat struct {
	Runtime  time.Duration
	RunCount uint64
}

// ProgramRunStats reads every loaded program's run time and count. The
// numbers cover the time run stats were enabled; read them before Close.
// A program whose info cannot be read is left out and counted in failed.
func (c *Consumer) ProgramRunStats() (stats map[string]ProgramRunStat, failed int) {
	stats = map[string]ProgramRunStat{}
	seen := map[*ebpf.Program]bool{}
	add := func(name string, p *ebpf.Program) {
		if p == nil || seen[p] {
			return
		}
		seen[p] = true
		s, err := p.Stats()
		if err != nil {
			failed++
			return
		}
		if _, dup := stats[name]; dup {
			name = "born/" + name
		}
		stats[name] = ProgramRunStat{Runtime: s.Runtime, RunCount: s.RunCount}
	}
	if c.coll != nil {
		for name, p := range c.coll.Programs {
			add(name, p)
		}
	}
	for name, p := range c.bornProgs {
		add(name, p)
	}
	return stats, failed
}
