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
	"encoding/json"
	"os"
	"sort"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// EnvVarPtraceStats names a file the ptrace tracer writes a JSON profile of
// its own work to when the trace ends: stops by kind, the time each kind
// cost the tracer thread, the tracer thread's CPU time, and the time spent
// hashing. It exists so a speedup is a measured number on a real build rather
// than a guess: every claim about tracer throughput in the design notes comes
// from this file. Unset (the default), the tracer carries no counters.
const EnvVarPtraceStats = "CILOCK_PTRACE_STATS"

// kindStat is a count and the wall time the tracer thread spent on it.
type kindStat struct {
	N  uint64 `json:"n"`
	Ns uint64 `json:"ns"`
}

// traceStats is one tracer thread's counters. It is owned by that thread and
// needs no lock; the shards' stats are summed when the trace ends.
type traceStats struct {
	// Kinds: the stops the loop classifies: syscall, exec, exit, signal, other.
	Kinds map[string]*kindStat `json:"kinds"`
	// Syscalls: stops by syscall number. Nothing fills it today.
	Syscalls map[uint64]*kindStat `json:"syscalls"`
	// WaitNs: time inside nextStop (blocked, or draining the kernel's queue).
	WaitNs uint64 `json:"wait_ns"`
	// ResumeNs: time spent in PTRACE_CONT / PTRACE_SYSCALL.
	ResumeNs uint64 `json:"resume_ns"`
	// HashNs / HashBytes: time and bytes in the digest of an opened file.
	HashNs    uint64 `json:"hash_ns"`
	HashBytes uint64 `json:"hash_bytes"`
	HashFiles uint64 `json:"hash_files"`
	// LoopNs: wall time of the whole event loop.
	LoopNs uint64 `json:"loop_ns"`
	// ThreadCPUNs: CPU time (user+system) the tracer thread consumed.
	ThreadCPUNs uint64 `json:"thread_cpu_ns"`
	// Handoffs: processes moved to another tracer thread.
	Handoffs uint64 `json:"handoffs,omitempty"`
	// SettleSleptNs / SettleSleeps: process-wide time slept in
	// ebpf.SettleForRead (on the tracer thread unless the hash was parked).
	SettleSleptNs int64 `json:"settle_slept_ns"`
	SettleSleeps  int64 `json:"settle_sleeps"`
	// Parked: hashes run off the tracer thread with the tracee held, and the
	// time those tracees spent parked.
	Parked   uint64 `json:"parked,omitempty"`
	ParkedNs uint64 `json:"parked_ns,omitempty"`
	// ParkWorkNs: from park to the hash finishing. ParkDelayNs: from the hash
	// finishing to the tracer resuming the tracee.
	ParkWorkNs  uint64 `json:"park_work_ns,omitempty"`
	ParkDelayNs uint64 `json:"park_delay_ns,omitempty"`

	t0 time.Time
}

func newTraceStats() *traceStats {
	return &traceStats{
		Kinds:    map[string]*kindStat{},
		Syscalls: map[uint64]*kindStat{},
		t0:       time.Now(),
	}
}

// statsFromEnv returns a live counter set when CILOCK_PTRACE_STATS is set.
func statsFromEnv() *traceStats {
	if os.Getenv(EnvVarPtraceStats) == "" {
		return nil
	}
	return newTraceStats()
}

// add records one event of a kind that cost d.
func (s *traceStats) add(kind string, d time.Duration) {
	if s == nil {
		return
	}
	k := s.Kinds[kind]
	if k == nil {
		k = &kindStat{}
		s.Kinds[kind] = k
	}
	k.N++
	k.Ns += uint64(d) //nolint:gosec // a duration is not negative
}

func (s *traceStats) addWait(d time.Duration) {
	if s != nil {
		s.WaitNs += uint64(d) //nolint:gosec // a duration is not negative
	}
}

func (s *traceStats) addResume(d time.Duration) {
	if s != nil {
		s.ResumeNs += uint64(d) //nolint:gosec // a duration is not negative
	}
}

// addHash is called from hashing goroutines as well as the tracer thread, so
// its counters are atomic; the nil receiver is a no-op.
func (s *traceStats) addHash(d time.Duration, bytes int64) {
	if s != nil {
		atomic.AddUint64(&s.HashNs, uint64(d)) //nolint:gosec // a duration is not negative
		atomic.AddUint64(&s.HashBytes, uint64(max(bytes, 0)))
		atomic.AddUint64(&s.HashFiles, 1)
	}
}

// finish stamps the loop wall time and this thread's CPU time. It must run
// on the tracer thread.
func (s *traceStats) finish() {
	if s == nil {
		return
	}
	s.LoopNs = uint64(time.Since(s.t0)) //nolint:gosec // a duration is not negative
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts); err == nil {
		s.ThreadCPUNs = uint64(ts.Nano()) //nolint:gosec // CPU time is not negative
	}
}

// statsReport is what the stats file holds.
type statsReport struct {
	Shards []*traceStats `json:"shards"`
	Total  *traceStats   `json:"total"`
	// StopsPerSec is every stop the loops took over the longest loop.
	StopsPerSec float64 `json:"stops_per_sec"`
	TopSyscalls []struct {
		Nr uint64 `json:"nr"`
		kindStat
	} `json:"top_syscalls"`
}

// writeStats sums the shards and writes the report to path.
func writeStats(path string, shards []*traceStats) {
	if path == "" || len(shards) == 0 {
		return
	}
	total := newTraceStats()
	var longest uint64
	for _, s := range shards {
		for k, v := range s.Kinds {
			t := total.Kinds[k]
			if t == nil {
				t = &kindStat{}
				total.Kinds[k] = t
			}
			t.N += v.N
			t.Ns += v.Ns
		}
		for nr, v := range s.Syscalls {
			t := total.Syscalls[nr]
			if t == nil {
				t = &kindStat{}
				total.Syscalls[nr] = t
			}
			t.N += v.N
			t.Ns += v.Ns
		}
		total.WaitNs += s.WaitNs
		total.ResumeNs += s.ResumeNs
		total.HashNs += s.HashNs
		total.HashBytes += s.HashBytes
		total.HashFiles += s.HashFiles
		total.ThreadCPUNs += s.ThreadCPUNs
		total.Handoffs += s.Handoffs
		total.Parked += s.Parked
		total.ParkedNs += s.ParkedNs
		total.ParkWorkNs += s.ParkWorkNs
		total.ParkDelayNs += s.ParkDelayNs
		if s.LoopNs > longest {
			longest = s.LoopNs
		}
	}
	total.LoopNs = longest
	total.SettleSleptNs = ebpf.SettleSleptNs.Load()
	total.SettleSleeps = ebpf.SettleSleeps.Load()
	rep := statsReport{Shards: shards, Total: total}
	var stops uint64
	for _, v := range total.Kinds {
		stops += v.N
	}
	if longest > 0 {
		rep.StopsPerSec = float64(stops) / (float64(longest) / 1e9)
	}
	type row = struct {
		Nr uint64 `json:"nr"`
		kindStat
	}
	for nr, v := range total.Syscalls {
		rep.TopSyscalls = append(rep.TopSyscalls, row{Nr: nr, kindStat: *v})
	}
	sort.Slice(rep.TopSyscalls, func(i, j int) bool { return rep.TopSyscalls[i].N > rep.TopSyscalls[j].N })
	if len(rep.TopSyscalls) > 12 {
		rep.TopSyscalls = rep.TopSyscalls[:12]
	}
	b, err := json.MarshalIndent(rep, "", " ")
	if err != nil {
		return
	}
	_ = os.WriteFile(path, b, 0o600) //nolint:gosec // a diagnostics file the operator asked for
}

// ptraceBusy is the trace overhead the ptrace loop measures on itself: from
// the root's first stop to the loop's return, less the time spent waiting in
// nextStop. While the loop is not waiting it is handling a stop, so a tracee
// is stopped on it. The kernel's own switch into and out of each stop falls
// in the wait and is not seen.
type ptraceBusy struct {
	start, end time.Time
	waited     time.Duration
	stops      uint64
}

// blocked is the busy time, nil when the loop never ran to its end.
func (b *ptraceBusy) blocked() *blockedTime {
	if b.start.IsZero() || b.end.Before(b.start) {
		return nil
	}
	busy := b.end.Sub(b.start) - b.waited
	if busy < 0 {
		busy = 0
	}
	return &blockedTime{wall: busy, sum: busy, n: b.stops}
}
