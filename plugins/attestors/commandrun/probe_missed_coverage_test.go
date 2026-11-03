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
	"errors"
	"strings"
	"testing"
)

// A probe the kernel hit without running its program is an event that never
// reached the ring, so no ring drop counter saw it (tracebench c-make,
// 2026-10-25: 218-670 openat returns skipped per run, source files missing as
// materials, the trace reported complete). The count is a gap, it is lost
// evidence for the network model, and --require-zero-drops refuses it.
func TestProbeEventsMissedIsALossNotACompleteTrace(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{ProbeEventsMissed: 7},
	})
	if c.Complete {
		t.Fatal("coverage is complete with probe events missed")
	}
	if g, ok := gapKinds(c)[GapProbeEventsMissed]; !ok || g.Count != 7 {
		t.Fatalf("gap %s = %+v, want count 7", GapProbeEventsMissed, g)
	}
	if c.Network == nil || c.Network.Lost != 7 || c.Network.Complete {
		t.Fatalf("network coverage = %+v, want the 7 missed events counted as lost", c.Network)
	}

	r := &CommandRun{Summary: &TraceSummary{Diagnostics: TraceDiagnostics{ProbeEventsMissed: 7}}}
	err := r.zeroDropsGate()
	var zd *ZeroDropsError
	if !errors.As(err, &zd) || zd.ProbeEventsMissed != 7 {
		t.Fatalf("zeroDropsGate = %v, want a ZeroDropsError carrying the 7 missed probe events", err)
	}
}

// Where the kernel does not report a probe's missed count, nothing is known
// about what it skipped: that is a gap of its own, never a silent zero.
func TestProbeMissesUnmeasuredIsAGap(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{ProbesMissedUnmeasured: 40},
	})
	if c.Complete {
		t.Fatal("coverage is complete with probe misses unmeasured")
	}
	if g, ok := gapKinds(c)[GapProbeMissesUnmeasured]; !ok || g.Count != 40 {
		t.Fatalf("gap %s = %+v, want count 40", GapProbeMissesUnmeasured, g)
	}
}

// Before 6.7 nothing reports an entry probe's missed count. Those are listed
// without a gap by default (an entry probe misses only on BPF recursion), and
// are a gap under --hardening strict. An unread return probe is a gap either
// way.
func TestUnreadEntryProbesAreAGapOnlyUnderStrict(t *testing.T) {
	m := ebpfProbeMisses{ReturnsUnmeasured: 2, EntriesUnmeasured: 30}
	if gap, listed := unmeasuredProbes(m, false); gap != 2 || listed != 30 {
		t.Fatalf("default: gap %d listed %d, want 2 and 30", gap, listed)
	}
	if gap, listed := unmeasuredProbes(m, true); gap != 32 || listed != 0 {
		t.Fatalf("strict: gap %d listed %d, want 32 and 0", gap, listed)
	}
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EntryProbesMissedUnmeasured: 30},
	})
	if _, ok := gapKinds(c)[GapProbeMissesUnmeasured]; ok {
		t.Fatalf("listed entry probes raised %s: %+v", GapProbeMissesUnmeasured, c.Gaps)
	}
}

// A 5.x kernel run with --require-zero-drops where every probe that can be
// read reports no miss: the entry probes no source covers are listed, and the
// gate passes. Unmeasured is not a measured loss, and network coverage being
// incomplete over them must not fail the gate by another road.
func TestZeroDropsPassesOnAPre67KernelWithNothingMissed(t *testing.T) {
	gap, listed := unmeasuredProbes(ebpfProbeMisses{EntriesUnmeasured: 34}, false)
	d := TraceDiagnostics{EBPFSendHookAttached: true, OpenWitnessAttached: true, ProbesMissedUnmeasured: gap, EntryProbesMissedUnmeasured: listed}
	r := &CommandRun{requireZeroDrops: true, Summary: &TraceSummary{Diagnostics: d}}
	r.Summary.Coverage = deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive}, Diagnostics: d})
	if err := r.zeroDropsGate(); err != nil {
		t.Fatalf("zeroDropsGate = %v; nothing measured was missed", err)
	}
	if _, ok := gapKinds(r.Summary.Coverage)[GapProbeMissesUnmeasured]; ok {
		t.Fatalf("plain --require-zero-drops raised %s", GapProbeMissesUnmeasured)
	}

	// The same run under --hardening strict carries the gap, and the gate
	// still fails only on measured misses.
	gap, listed = unmeasuredProbes(ebpfProbeMisses{EntriesUnmeasured: 34}, true)
	d = TraceDiagnostics{ProbesMissedUnmeasured: gap, EntryProbesMissedUnmeasured: listed}
	c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive}, Diagnostics: d})
	if g, ok := gapKinds(c)[GapProbeMissesUnmeasured]; !ok || g.Count != 34 {
		t.Fatalf("strict: gap %s = %+v, want count 34", GapProbeMissesUnmeasured, g)
	}
	r = &CommandRun{requireZeroDrops: true, hardeningStrict: true, Summary: &TraceSummary{Diagnostics: d}}
	if err := r.zeroDropsGate(); err != nil {
		t.Fatalf("strict zeroDropsGate = %v; an unmeasured probe is a gap, not a measured drop", err)
	}
}

// Network coverage over every path is complete only when no probe was left
// unmeasured: an unread probe may have skipped a connect or a send.
func TestUnmeasuredProbesKeepNetworkCoverageIncomplete(t *testing.T) {
	all := func() *NetworkCoverage {
		return &NetworkCoverage{Model: NetworkCoverageModel, Observed: NetworkCoveragePaths()}
	}
	n := all()
	n.settle(0)
	if !n.Complete {
		t.Fatalf("every path observed, nothing lost or unmeasured: Complete = false (%+v)", n)
	}
	n = all()
	n.settle(3)
	if n.Complete {
		t.Fatalf("3 probes unmeasured: Complete = true (%+v)", n)
	}
	for name, d := range map[string]TraceDiagnostics{
		"return probes unmeasured": {EBPFSendHookAttached: true, OpenWitnessAttached: true, ProbesMissedUnmeasured: 2},
		"entry probes unmeasured":  {EBPFSendHookAttached: true, OpenWitnessAttached: true, EntryProbesMissedUnmeasured: 30},
	} {
		if nc := deriveNetworkCoverage(TraceBackendEBPF, d); nc.Complete {
			t.Errorf("%s: network coverage complete (%+v)", name, nc)
		}
	}
}

// Before 6.7 on a kernel that preempts kernel code (full or rt, or a mode it
// could not read), a bpf() map syscall holds bpf_prog_active preemptibly and
// every kprobe program run on that CPU meanwhile is skipped with no counter:
// 42-51% of kprobe events lost uncounted on 6.1 preempt=full (kernel lane,
// FINDINGS #2). An entry probe is then no longer "misses only on BPF
// recursion": every unread one is a gap, and the gap says why.
func TestUnreadEntryProbesAreAGapWhenKprobeSkipsGoUncounted(t *testing.T) {
	m := ebpfProbeMisses{ReturnsUnmeasured: 2, EntriesUnmeasured: 30, KprobeSkipsUncounted: true}
	if gap, listed := unmeasuredProbes(m, false); gap != 32 || listed != 0 {
		t.Fatalf("gap %d listed %d, want 32 and 0", gap, listed)
	}
	d := TraceDiagnostics{ProbesMissedUnmeasured: 32, KprobeSkipsUncounted: true}
	c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive}, Diagnostics: d})
	g, ok := gapKinds(c)[GapProbeMissesUnmeasured]
	if !ok || g.Count != 32 || !strings.Contains(g.Detail, "bpf_prog_active") {
		t.Fatalf("gap %s = %+v, want count 32 naming bpf_prog_active", GapProbeMissesUnmeasured, g)
	}
}
