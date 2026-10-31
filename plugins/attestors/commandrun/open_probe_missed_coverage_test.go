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
	"slices"
	"strings"
	"testing"
)

// Every counted probe miss on the crawl box was return:__x64_sys_openat (the
// kretprobe's instance pool, shared host-wide). When the kernel names every
// missed probe and each is an open-family syscall, what was lost is opens and
// nothing else: the gap is open-probe-missed, files only. Anything less certain
// (an unnamed miss, a non-open probe, rank 2's sys_exit, which fires for every
// syscall, or a By that does not add up to the total) stays probe-events-missed
// over every dimension.
func TestOpenProbeMissesAreFilesOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		total uint64
		by    map[string]uint64
		want  string
	}{
		"fexit openat":          {5, map[string]uint64{"exit:__x64_sys_openat": 5}, GapOpenProbeMissed},
		"kretprobe openat pair": {5, map[string]uint64{"return:__x64_sys_openat": 3, "return:__arm64_sys_openat2": 2}, GapOpenProbeMissed},
		"open and creat":        {4, map[string]uint64{"entry:__x64_sys_open": 1, "return:__x64_sys_creat": 3}, GapOpenProbeMissed},
		"plus a connect":        {6, map[string]uint64{"return:__x64_sys_openat": 3, "return:__arm64_sys_openat2": 2, "return:__x64_sys_connect": 1}, GapProbeEventsMissed},
		"rank 2 sys_exit":       {5, map[string]uint64{"exit:sys_exit": 5}, GapProbeEventsMissed},
		"by empty":              {5, nil, GapProbeEventsMissed},
		"by short of the total": {7, map[string]uint64{"return:__x64_sys_openat": 5}, GapProbeEventsMissed},
		"by over the total":     {3, map[string]uint64{"return:__x64_sys_openat": 5}, GapProbeEventsMissed},
		"unknown prefix":        {5, map[string]uint64{"tp:__x64_sys_openat": 5}, GapProbeEventsMissed},
		"open_by_handle_at":     {5, map[string]uint64{"return:__x64_sys_open_by_handle_at": 5}, GapProbeEventsMissed},
		"not a syscall wrapper": {5, map[string]uint64{"return:do_filp_open": 5}, GapProbeEventsMissed},
		"non-open key at zero":  {5, map[string]uint64{"return:__x64_sys_openat": 5, "return:__x64_sys_connect": 0}, GapProbeEventsMissed},
	} {
		t.Run(name, func(t *testing.T) {
			d := TraceDiagnostics{EBPFSendHookAttached: true, ProbeEventsMissed: tc.total, ProbeEventsMissedBy: tc.by}
			c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive}, Diagnostics: d})
			gaps := gapKinds(c)
			other := GapProbeEventsMissed
			if tc.want == GapProbeEventsMissed {
				other = GapOpenProbeMissed
			}
			g, ok := gaps[tc.want]
			if !ok || g.Count != tc.total {
				t.Fatalf("gap %s = %+v (gaps %+v), want count %d", tc.want, g, c.Gaps, tc.total)
			}
			if _, ok := gaps[other]; ok {
				t.Fatalf("both %s and %s recorded: %+v", tc.want, other, c.Gaps)
			}
			dims := c.Dimensions
			if dims.Files.Complete || !slices.Contains(dims.Files.Gaps, tc.want) {
				t.Errorf("files = %+v, want incomplete listing %s", dims.Files, tc.want)
			}
			if tc.want == GapOpenProbeMissed {
				if !dims.Exec.Complete {
					t.Errorf("exec = %+v, want complete: only opens were lost", dims.Exec)
				}
				if slices.Contains(dims.Network.Gaps, GapOpenProbeMissed) {
					t.Errorf("network lists %s: %+v", GapOpenProbeMissed, dims.Network)
				}
				if c.Network.Lost != 0 {
					t.Errorf("network.lost = %d, want 0: a missed open is not a lost network event", c.Network.Lost)
				}
				for probe := range tc.by {
					if !strings.Contains(g.Detail, probe) {
						t.Errorf("detail %q does not name %s", g.Detail, probe)
					}
				}
			} else {
				if dims.Exec.Complete || dims.Network.Complete {
					t.Errorf("dimensions = %+v, want every one incomplete", dims)
				}
				if c.Network.Lost != tc.total {
					t.Errorf("network.lost = %d, want %d", c.Network.Lost, tc.total)
				}
			}
		})
	}
}

// A missed open is still a measured loss: --require-zero-drops refuses it the
// same as any other missed probe.
func TestOpenProbeMissedFailsZeroDrops(t *testing.T) {
	d := TraceDiagnostics{ProbeEventsMissed: 5, ProbeEventsMissedBy: map[string]uint64{"exit:__x64_sys_openat": 5}}
	r := &CommandRun{Summary: &TraceSummary{Diagnostics: d}}
	if err := r.zeroDropsGate(); err == nil {
		t.Fatal("zeroDropsGate passed with 5 missed opens")
	}
}

func TestOpenProbeMissesOnly(t *testing.T) {
	if openProbeMissesOnly(nil, 0) || openProbeMissesOnly(map[string]uint64{}, 0) {
		t.Fatal("no misses classified as open misses")
	}
	if !openProbeMissesOnly(map[string]uint64{"exit:__arm64_sys_openat": 2}, 2) {
		t.Fatal("arm64 fexit openat not classified as an open miss")
	}
}

// diagnostics.capture.open says which open-capture rank ran, so a matcher
// knows which completeness guarantee the trace carries. Absent (nil) means an
// older producer or a backend with no rank chain, and writes nothing.
func TestCaptureOpenDiagnosticsJSON(t *testing.T) {
	b, err := json.Marshal(TraceDiagnostics{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "capture") {
		t.Fatalf("empty diagnostics carry capture: %s", b)
	}

	d := TraceDiagnostics{Capture: &CaptureDiagnostics{Open: &OpenCaptureDiagnostics{
		Rank: 1, Mechanism: "fexit", Symbols: []string{"__x64_sys_openat", "__x64_sys_openat2"},
		MissSource: "prog-info", Forced: true,
		TriedAndFailed: []OpenCaptureAttempt{{Rank: 1, Mechanism: "fexit", Reason: "r"}},
		ExitNoEntry:    2, InflightFail: 3, Emitted: 400, ScratchFail: 1,
	}}}
	b, err = json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Capture struct {
			Open map[string]json.RawMessage `json:"open"`
		} `json:"capture"`
	}
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"rank", "mechanism", "symbols", "missSource", "forced", "triedAndFailed",
		"exitNoEntry", "inflightFail", "emitted", "scratchFail"} {
		if _, ok := back.Capture.Open[k]; !ok {
			t.Errorf("capture.open.%s missing: %s", k, b)
		}
	}
	if _, ok := back.Capture.Open["maxactive"]; ok {
		t.Errorf("capture.open.maxactive written for rank 1: %s", b)
	}
	if string(back.Capture.Open["rank"]) != "1" || string(back.Capture.Open["emitted"]) != "400" {
		t.Errorf("capture.open = %s", b)
	}

	// Rank 3 with nothing counted: the zero counters are omitted, maxactive is not.
	d = TraceDiagnostics{Capture: &CaptureDiagnostics{Open: &OpenCaptureDiagnostics{
		Rank: 3, Mechanism: "kretprobe", Symbols: []string{"__x64_sys_openat"}, MissSource: "link-info", MaxActive: 4096,
	}}}
	b, _ = json.Marshal(d)
	back.Capture.Open = nil
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if string(back.Capture.Open["maxactive"]) != "4096" {
		t.Errorf("rank 3 maxactive not written: %s", b)
	}
	for _, k := range []string{"exitNoEntry", "inflightFail", "emitted", "scratchFail", "forced", "triedAndFailed"} {
		if _, ok := back.Capture.Open[k]; ok {
			t.Errorf("zero capture.open.%s written: %s", k, b)
		}
	}
}

// The summary's capture block is the stashed open capture, and is absent
// when nothing was stashed (ptrace, macOS, an older consumer).
func TestCaptureDiagnosticsFromStash(t *testing.T) {
	oc := &OpenCaptureDiagnostics{Rank: 2, Mechanism: "raw_tracepoint", Symbols: []string{"openat"}, MissSource: "prog-info", Emitted: 9}
	if got := (&CommandRun{openCapture: oc}).captureDiagnostics(); got == nil || got.Open != oc {
		t.Fatalf("captureDiagnostics = %+v, want open %+v", got, oc)
	}
	if got := (&CommandRun{}).captureDiagnostics(); got != nil {
		t.Fatalf("captureDiagnostics with nothing stashed = %+v, want nil", got)
	}
}

// An x32 open under the raw tracepoint rank is counted as unrecorded: nothing
// has shown that rank handles the tagged number. The fexit rank hooks the
// shared wrapper and owes no such gap.
func TestX32OpensUnderRawTracepointAreUnrecorded(t *testing.T) {
	d := TraceDiagnostics{OpensRecorded: 10, Capture: &CaptureDiagnostics{Open: &OpenCaptureDiagnostics{Rank: 2, Mechanism: "raw_tracepoint", X32Opens: 3}}}
	if got := opensUnrecordedCount(d); got != 3 {
		t.Errorf("rank 2 with 3 x32 opens: opens-unrecorded %d, want 3", got)
	}
	d.Capture.Open.Rank = 1
	if got := opensUnrecordedCount(d); got != 0 {
		t.Errorf("rank 1: opens-unrecorded %d, want 0", got)
	}
	d.Capture.Open.Rank = 2
	d.OpensRecorded = 0
	d.FanotifyOnlyOpens = 4
	if got := opensUnrecordedCount(d); got != 7 {
		t.Errorf("rank 2, no opens recorded, 4 fanotify-only, 3 x32: %d, want 7", got)
	}
}

// Rank 2 reads its x32 count from open_capture_counters. When that read fails
// the count is unknown, not zero: the trace must carry opens-unrecorded and
// must not claim its files complete. Rank 1 owes nothing for x32 opens.
func TestUnreadableOpenCountersUnderRawTracepointAreAFilesGap(t *testing.T) {
	cov := func(rank int) *TraceCoverage {
		return deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive},
			Diagnostics: TraceDiagnostics{OpensRecorded: 10, Capture: &CaptureDiagnostics{Open: &OpenCaptureDiagnostics{
				Rank: rank, Mechanism: "raw_tracepoint", CountersUnread: "open_capture_counters[4]: no such key"}}}})
	}
	c := cov(2)
	n := 0
	for _, g := range c.Gaps {
		if g.Kind == GapOpensUnrecorded {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("rank 2, counters unreadable: %d opens-unrecorded gaps, want exactly 1: %+v", n, c.Gaps)
	}
	if c.Dimensions == nil || c.Dimensions.Files.Complete {
		t.Fatalf("rank 2, counters unreadable: files dimension %+v claims complete", c.Dimensions)
	}
	for _, g := range cov(1).Gaps {
		if g.Kind == GapOpensUnrecorded {
			t.Fatalf("rank 1 owes no x32 gap: %+v", g)
		}
	}
}
