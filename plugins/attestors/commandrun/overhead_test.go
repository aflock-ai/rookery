// jade:ring local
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
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func near(t *testing.T, what string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: missing, want %v", what, want)
	}
	if math.Abs(*got-want) > 1e-9 {
		t.Fatalf("%s = %v, want %v", what, *got, want)
	}
}

func clockAt(attach, run, detach time.Duration) *overheadClock {
	t0 := time.Unix(1_000_000, 0)
	return &overheadClock{setupStart: t0, started: t0.Add(attach), exited: t0.Add(attach + run), detached: t0.Add(attach + run + detach)}
}

// The headline is attach + the in-run blocked wall time + detach, over the
// untraced-equivalent wall (wall minus that).
func TestOverheadTotalSumsTheCriticalPathParts(t *testing.T) {
	o := clockAt(400*time.Millisecond, 10*time.Second, 600*time.Millisecond)
	o.fanotify = &blockedTime{wall: time.Second, sum: 7 * time.Second, n: 4000}
	d := o.diagnostics("ebpf", false)

	near(t, "total.seconds", d.Total.Seconds, 2.0)
	near(t, "total.wallSeconds", d.Total.WallSeconds, 11.0)
	near(t, "total.ratio", d.Total.Ratio, 2.0/9.0)
	if got := strings.Join(d.Total.Parts, ","); got != "attach,fanotifyWait,detach" {
		t.Fatalf("parts = %s", got)
	}
	if d.FanotifyWait.Count == nil || *d.FanotifyWait.Count != 4000 {
		t.Fatalf("fanotifyWait.count = %v, want 4000", d.FanotifyWait.Count)
	}
	// The per-event sum is detail: absent by default, and never in the total.
	if d.FanotifyWait.ThreadSeconds != nil || d.FanotifyHash != nil || d.BPF != nil {
		t.Fatalf("opt-in detail present by default: %+v", d)
	}
	if d.PtraceStop.Status != OverheadNotMeasured || d.PtraceStop.Seconds != nil {
		t.Fatalf("ptraceStop on the eBPF backend = %+v, want not_measured without seconds", d.PtraceStop)
	}
}

// On ptrace with fanotify armed, the two in-run figures can overlap, so only
// the larger is counted: 1 s of fanotify waits inside 5 s of stops is 5 s,
// not 6 (Codex review of #16951).
func TestOverheadPtraceBackendCountsTheLargerInRunPart(t *testing.T) {
	o := clockAt(time.Second, 20*time.Second, time.Second)
	o.ptrace = &blockedTime{wall: 5 * time.Second, n: 1e6}
	o.fanotify = &blockedTime{wall: time.Second, n: 10}
	d := o.diagnostics("ptrace+seccomp", false)
	near(t, "total.seconds", d.Total.Seconds, 7.0)
	if got := strings.Join(d.Total.Parts, ","); got != "attach,ptraceStop,detach" {
		t.Fatalf("parts = %s", got)
	}
	// Both are still reported on their own.
	near(t, "fanotifyWait.seconds", d.FanotifyWait.Seconds, 1.0)
	near(t, "ptraceStop.seconds", d.PtraceStop.Seconds, 5.0)

	o.fanotify.wall = 8 * time.Second
	d = o.diagnostics("ptrace+seccomp", false)
	near(t, "total.seconds", d.Total.Seconds, 10.0)
	if got := strings.Join(d.Total.Parts, ","); got != "attach,fanotifyWait,detach" {
		t.Fatalf("parts = %s", got)
	}
}

// Whatever the in-run figures say, the headline never exceeds the wall:
// waits that overlap the attach window, or each other, cannot push it past.
func TestOverheadTotalNeverExceedsWall(t *testing.T) {
	o := clockAt(time.Second, 2*time.Second, time.Second)
	o.fanotify = &blockedTime{wall: 3 * time.Second}
	o.ptrace = &blockedTime{wall: 9 * time.Second}
	d := o.diagnostics("ptrace+seccomp", false)
	if *d.Total.Seconds > *d.Total.WallSeconds {
		t.Fatalf("total %v s > wall %v s", *d.Total.Seconds, *d.Total.WallSeconds)
	}
	near(t, "total.seconds", d.Total.Seconds, 4.0)
	if d.Total.Ratio != nil {
		t.Fatalf("ratio %v with no untraced time left", *d.Total.Ratio)
	}
}

// A figure that was not measured is never written as 0: its seconds are
// absent and it says why, and the headline is not claimed.
func TestOverheadUnmeasuredIsNeverZero(t *testing.T) {
	o := clockAt(time.Second, time.Second, time.Second)
	o.exited = time.Time{}
	d := o.diagnostics("ebpf", true)
	if d.Detach.Status != OverheadNotMeasured || d.Detach.Seconds != nil || d.Detach.Reason == "" {
		t.Fatalf("detach = %+v", d.Detach)
	}
	if d.Total.Status != OverheadNotMeasured || d.Total.Seconds != nil || d.Total.Ratio != nil {
		t.Fatalf("total = %+v", d.Total)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{`"detach":{"status":"not_measured","reason"`, `"fanotifyWait":{"status":"not_measured","reason":"fanotify not armed"}`} {
		if !strings.Contains(string(raw), f) {
			t.Fatalf("json %s lacks %s", raw, f)
		}
	}
}

// A measured zero is written as 0, with status measured.
func TestOverheadMeasuredZeroIsWritten(t *testing.T) {
	o := clockAt(0, time.Second, 0)
	o.fanotify = &blockedTime{}
	raw, err := json.Marshal(o.diagnostics("ebpf", false))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"fanotifyWait":{"status":"measured","seconds":0,"count":0}`) {
		t.Fatalf("json %s", raw)
	}
}

func TestOverheadDetailAddsTheBreakdown(t *testing.T) {
	o := clockAt(time.Second, time.Second, time.Second)
	o.fanotify = &blockedTime{wall: time.Second, sum: 3 * time.Second, n: 3}
	o.fanHash = 2 * time.Second
	o.bpf = &BPFOverhead{Status: OverheadNotMeasured, Reason: "enable stats: operation not permitted"}
	d := o.diagnostics("ebpf", true)
	near(t, "fanotifyWait.threadSeconds", d.FanotifyWait.ThreadSeconds, 3)
	if d.FanotifyHash == nil {
		t.Fatal("fanotifyHash missing with detail on")
	}
	near(t, "fanotifyHash.seconds", d.FanotifyHash.Seconds, 2)
	if d.BPF == nil || d.BPF.Status != OverheadNotMeasured {
		t.Fatalf("bpf = %+v", d.BPF)
	}
	// Neither the hash (a subset of the wait) nor BPF CPU time is in the headline.
	near(t, "total.seconds", d.Total.Seconds, 3)
}

func TestOverheadStatsOptIn(t *testing.T) {
	for v, want := range map[string]bool{"": false, "0": false, "true": false, "1": true} {
		t.Setenv(EnvVarTraceOverheadStats, v)
		if got := overheadStatsRequested(); got != want {
			t.Errorf("%s=%q: requested = %v, want %v", EnvVarTraceOverheadStats, v, got, want)
		}
	}
}

// A BPF figure that misses any program is no measurement: not_measured with no
// totals, never a measured zero (Codex review of #16951).
func TestBPFOverheadIsNotMeasuredUnlessEveryProgramWasRead(t *testing.T) {
	two := map[string]programRun{"a": {time.Second, 10}, "b": {2 * time.Second, 5}}
	for name, tc := range map[string]struct {
		runs   map[string]programRun
		failed int
	}{"all failed": {nil, 7}, "some failed": {two, 1}, "none read": {nil, 0}} {
		b := bpfOverhead(tc.runs, tc.failed, false)
		if b.Status != OverheadNotMeasured || b.CPUSeconds != nil || b.RunCount != nil || b.Programs != nil || b.Reason == "" {
			t.Errorf("%s: %+v, want not_measured with a reason and no totals", name, b)
		}
	}
	b := bpfOverhead(two, 0, true)
	if b.Status != OverheadMeasured || b.RunCount == nil || *b.RunCount != 15 || len(b.Programs) != 2 {
		t.Fatalf("all read: %+v", b)
	}
	near(t, "bpf.cpuSeconds", b.CPUSeconds, 3)
	if b.Reason == "" {
		t.Fatal("stats already on host-wide is not said")
	}
}
