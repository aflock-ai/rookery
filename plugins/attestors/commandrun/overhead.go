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

package commandrun

import (
	"fmt"
	"os"
	"time"
)

// EnvVarTraceOverheadStats turns on the overhead detail that costs something
// on the build's path or on the host: eBPF program run-time statistics
// (BPF_ENABLE_STATS is host-wide while held) and the per-mechanism breakdown
// beyond the headline. docs/design/planned/trace-overhead-accounting.md.
const EnvVarTraceOverheadStats = "CILOCK_TRACE_OVERHEAD_STATS"

func overheadStatsRequested() bool { return os.Getenv(EnvVarTraceOverheadStats) == "1" }

// Overhead figure states. A figure that was not measured says so; it never
// reads as zero.
const (
	OverheadMeasured    = "measured"
	OverheadNotMeasured = "not_measured"
)

// OverheadFigure is one measured cost the tracer put on the build.
type OverheadFigure struct {
	Status  string   `json:"status"`
	Seconds *float64 `json:"seconds,omitempty"`
	Count   *uint64  `json:"count,omitempty"`
	// ThreadSeconds is the per-event sum (opt-in): with parallel blocked
	// tasks it exceeds Seconds, the wall time any of them was blocked.
	ThreadSeconds *float64 `json:"threadSeconds,omitempty"`
	Reason        string   `json:"reason,omitempty"`
}

// OverheadTotal is the headline: the wall time the tracer put on the build's
// critical path, and that over the untraced-equivalent wall time.
type OverheadTotal struct {
	Status      string   `json:"status"`
	Seconds     *float64 `json:"seconds,omitempty"`
	Ratio       *float64 `json:"ratio,omitempty"`
	WallSeconds *float64 `json:"wallSeconds,omitempty"`
	// Parts names the figures summed into Seconds: attach, the larger of the
	// in-run waits, detach.
	Parts  []string `json:"parts,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

// BPFProgramCost is one eBPF program's kernel run time over the trace.
type BPFProgramCost struct {
	CPUSeconds float64 `json:"cpuSeconds"`
	RunCount   uint64  `json:"runCount"`
}

// BPFOverhead is the eBPF programs' run time (opt-in). CPU time over every
// CPU, including runs for processes that are not the build, so it is never
// summed into the wall-time headline.
type BPFOverhead struct {
	Status     string                    `json:"status"`
	CPUSeconds *float64                  `json:"cpuSeconds,omitempty"`
	RunCount   *uint64                   `json:"runCount,omitempty"`
	Programs   map[string]BPFProgramCost `json:"programs,omitempty"`
	Reason     string                    `json:"reason,omitempty"`
}

// OverheadDiagnostics is summary.diagnostics.overhead. Informational: no
// policy reads it.
type OverheadDiagnostics struct {
	Total        OverheadTotal   `json:"total"`
	Attach       OverheadFigure  `json:"attach"`
	FanotifyWait OverheadFigure  `json:"fanotifyWait"`
	PtraceStop   OverheadFigure  `json:"ptraceStop"`
	Detach       OverheadFigure  `json:"detach"`
	FanotifyHash *OverheadFigure `json:"fanotifyHash,omitempty"`
	BPF          *BPFOverhead    `json:"bpf,omitempty"`
}

// overheadClock is what the trace measured about itself. Zero times and nil
// mechanisms are "not measured".
type overheadClock struct {
	setupStart time.Time // tracing setup began (before BPF load, fanotify marks)
	started    time.Time // c.Start() is about to run
	exited     time.Time // the traced command exited
	detached   time.Time // the tracer finished draining and merging

	fanotify *blockedTime // nil: fanotify was not armed
	fanHash  time.Duration
	ptrace   *blockedTime // nil: not the ptrace backend
	bpf      *BPFOverhead // nil: not requested
}

// blockedTime is the wall time some tracee was blocked on the tracer, the
// per-event sum, and the number of events.
type blockedTime struct {
	wall, sum time.Duration
	n         uint64
}

func secs(d time.Duration) *float64 { s := d.Seconds(); return &s }
func count(n uint64) *uint64        { return &n }

func measuredFigure(d time.Duration) OverheadFigure {
	return OverheadFigure{Status: OverheadMeasured, Seconds: secs(d)}
}

func notMeasured(reason string) OverheadFigure {
	return OverheadFigure{Status: OverheadNotMeasured, Reason: reason}
}

func span(from, to time.Time, what string) OverheadFigure {
	if from.IsZero() || to.IsZero() || to.Before(from) {
		return notMeasured(what + " not timed")
	}
	return measuredFigure(to.Sub(from))
}

func blockedFigure(b *blockedTime, detail bool, reason string) OverheadFigure {
	if b == nil {
		return notMeasured(reason)
	}
	f := measuredFigure(b.wall)
	f.Count = count(b.n)
	if detail {
		f.ThreadSeconds = secs(b.sum)
	}
	return f
}

// diagnostics builds summary.diagnostics.overhead. detail adds the opt-in
// breakdown.
func (o *overheadClock) diagnostics(backend string, detail bool) *OverheadDiagnostics {
	d := &OverheadDiagnostics{
		Attach:       span(o.setupStart, o.started, "attach"),
		Detach:       span(o.exited, o.detached, "detach"),
		FanotifyWait: blockedFigure(o.fanotify, detail, "fanotify not armed"),
		PtraceStop:   blockedFigure(o.ptrace, detail, "backend "+backend),
	}
	if detail && o.fanotify != nil {
		f := measuredFigure(o.fanHash)
		d.FanotifyHash = &f
	}
	if detail {
		d.BPF = o.bpf
	}
	if d.Attach.Status != OverheadMeasured || d.Detach.Status != OverheadMeasured {
		d.Total = OverheadTotal{Status: OverheadNotMeasured, Reason: "attach or detach not timed"}
		return d
	}
	// The in-run part is one figure. fanotify waits and ptrace stops can
	// overlap (one tracee waits on fanotify while the tracer serves another's
	// stop), and their sum can double count, so the larger of the two stands:
	// a lower bound of their union. It is capped at the run window so the
	// headline never exceeds the wall it is a share of (Codex review of
	// #16951).
	var inRun time.Duration
	inRunPart := ""
	if o.fanotify != nil {
		inRun, inRunPart = o.fanotify.wall, "fanotifyWait"
	}
	if o.ptrace != nil && (inRunPart == "" || o.ptrace.wall > inRun) {
		inRun, inRunPart = o.ptrace.wall, "ptraceStop"
	}
	if run := o.exited.Sub(o.started); inRun > run {
		inRun = max(run, 0)
	}
	total := o.started.Sub(o.setupStart) + inRun + o.detached.Sub(o.exited)
	parts := []string{"attach"}
	if inRunPart != "" {
		parts = append(parts, inRunPart)
	}
	parts = append(parts, "detach")
	wall := o.detached.Sub(o.setupStart)
	d.Total = OverheadTotal{Status: OverheadMeasured, Seconds: secs(total), WallSeconds: secs(wall), Parts: parts}
	if untraced := wall - total; untraced > 0 {
		r := total.Seconds() / untraced.Seconds()
		d.Total.Ratio = &r
	}
	return d
}

// closeBPFRunStats turns BPF run-time stats off if this run turned them on.
func (r *CommandRun) closeBPFRunStats() {
	if r.bpfRunStats != nil {
		_ = r.bpfRunStats.Close()
		r.bpfRunStats = nil
	}
}

// programRun is one BPF program's accumulated run time and run count.
type programRun struct {
	runtime time.Duration
	count   uint64
}

// bpfOverhead is the opt-in bpf figure from the programs' stats. A figure
// that does not cover every program is not a measurement of the tracer's BPF
// cost, so a failed read, or no program read at all, is not_measured with no
// totals (Codex review of #16951).
func bpfOverhead(runs map[string]programRun, failed int, statsWereOn bool) *BPFOverhead {
	if failed > 0 {
		return &BPFOverhead{Status: OverheadNotMeasured,
			Reason: fmt.Sprintf("the stats of %d of %d programs could not be read", failed, failed+len(runs))}
	}
	if len(runs) == 0 {
		return &BPFOverhead{Status: OverheadNotMeasured, Reason: "no program stats read"}
	}
	b := &BPFOverhead{Status: OverheadMeasured, Programs: make(map[string]BPFProgramCost, len(runs))}
	var total time.Duration
	var n uint64
	for name, p := range runs {
		b.Programs[name] = BPFProgramCost{CPUSeconds: p.runtime.Seconds(), RunCount: p.count}
		total += p.runtime
		n += p.count
	}
	b.CPUSeconds, b.RunCount = secs(total), count(n)
	if statsWereOn {
		b.Reason = "run stats were already enabled host-wide"
	}
	return b
}
