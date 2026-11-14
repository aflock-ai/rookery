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
	"strings"
	"testing"
)

func gapKinds(c *TraceCoverage) map[string]TraceGap {
	out := map[string]TraceGap{}
	for _, g := range c.Gaps {
		out[g.Kind] = g
	}
	return out
}

// A clean eBPF trace has one gap left: the network paths it does not record
// every occurrence of (connect through io_uring or compat, accept, receive).
// Until it records them, a trace that says "complete" would be read as one
// that saw the build reach no network, which it cannot show (#14821).
func TestDeriveTraceCoverage_CleanEBPFWithFanotifyLacksOnlyNetworkPaths(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpenWitnessAttached: true, Capture: observedReceipts()},
	})
	if c.Complete || len(c.Gaps) != 1 || c.Gaps[0].Kind != GapNetworkPathsUnobserved || c.Tracer != TraceBackendEBPF {
		t.Fatalf("clean eBPF+fanotify coverage = %+v, want exactly the %s gap", c, GapNetworkPathsUnobserved)
	}
}

func TestDeriveTraceCoverage_FanotifyStates(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  fanotifyOutcome
		want string
	}{
		{"disabled", fanotifyOutcome{State: fanotifyDisabled, Reason: "CILOCK_FANOTIFY=off"}, GapFanotifyDisabled},
		{"unavailable", fanotifyOutcome{State: fanotifyUnavailable, Reason: "FanotifyInit: operation not permitted"}, GapFanotifyUnavailable},
		// Nothing recorded which state fanotify was in: fail closed.
		{"unknown", fanotifyOutcome{}, GapFanotifyStateUnknown},
	} {
		for _, backend := range []string{TraceBackendEBPF, TraceBackendPtrace} {
			t.Run(tc.name+"/"+backend, func(t *testing.T) {
				c := deriveTraceCoverage(traceCoverageInput{Backend: backend, Fanotify: tc.out})
				g, ok := gapKinds(c)[tc.want]
				if !ok || c.Complete {
					t.Fatalf("coverage %+v: want gap %q and complete=false", c, tc.want)
				}
				if tc.out.Reason != "" && !strings.Contains(g.Detail, tc.out.Reason) {
					t.Errorf("gap detail %q does not carry the reason %q", g.Detail, tc.out.Reason)
				}
			})
		}
	}
}

func TestDeriveTraceCoverage_LinuxCountersBecomeCountedGaps(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:  TraceBackendEBPF,
		Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{
			RingbufOpenatDrops:     3,
			RingbufReadTapDrops:    1,
			FanotifyTimeouts:       2,
			FanotifyQueueOverflows: 1,
			FanotifyDigestsCapHit:  4,
			UnhashedOpensTotal:     5,

			FanotifyIgnoreMarkRemoveErrors: 2,
		},
	})
	k := gapKinds(c)
	if c.Complete {
		t.Fatal("counted losses must make coverage incomplete")
	}
	for kind, want := range map[string]uint64{GapEventsDropped: 4, GapFanotifyEventsLost: 9, GapOpensUnhashed: 5} {
		if k[kind].Count != want {
			t.Errorf("%s count = %d, want %d (gaps %+v)", kind, k[kind].Count, want, c.Gaps)
		}
	}
}

// Either way a file under a live ignore mark is written, by a close-write
// the handler saw or a writable shared mapping the eBPF tracer saw, a read
// may have gone undelivered: a coverage gap (#15568, review of #15574).
func TestDeriveTraceCoverage_RewritesOfIgnoredFilesAreAWindowGap(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{FanotifyUnobservedRewriteWindows: 3, FanotifySharedWritesWhileIgnored: 2},
	})
	if c.Complete || gapKinds(c)[GapFanotifyRewriteWindow].Count != 5 {
		t.Fatalf("want %s count 5 and complete=false, got %+v", GapFanotifyRewriteWindow, c)
	}
	c = deriveTraceCoverage(traceCoverageInput{
		Backend:  TraceBackendEBPF,
		Fanotify: fanotifyOutcome{State: fanotifyActive},
	})
	if g, ok := gapKinds(c)[GapFanotifyRewriteWindow]; ok {
		t.Fatalf("no rewrite, yet %+v", g)
	}
}

// #15605: a fanotify reader that failed and a kernel denial are each a named
// gap, and stalls at the in-flight cap are not (nothing was lost).
func TestDeriveTraceCoverage_FanotifyReaderFailureAndDenialAreGaps(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:  TraceBackendPtrace,
		Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{FanotifyReaderFailures: 1, FanotifyKernelDenials: 2,
			FanotifyInflightStalls: 40},
	})
	gaps := gapKinds(c)
	if c.Complete || gaps[GapFanotifyReaderFailed].Count != 1 || gaps[GapFanotifyKernelDenied].Count != 2 {
		t.Fatalf("want %s 1 and %s 2, complete=false; got %+v", GapFanotifyReaderFailed, GapFanotifyKernelDenied, c)
	}
	c = deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{FanotifyInflightStalls: 40},
	})
	for _, k := range []string{GapFanotifyReaderFailed, GapFanotifyKernelDenied} {
		if g, ok := gapKinds(c)[k]; ok {
			t.Fatalf("stalls alone gave %+v", g)
		}
	}
}

// #15879: events the pgid gate could not tie to the build (no pidfd for the
// build's leader) were treated as foreign; the attestation names that.
func TestDeriveTraceCoverage_PgidLeaderUnboundIsAGap(t *testing.T) {
	for _, backend := range []string{TraceBackendEBPF, TraceBackendPtrace} {
		c := deriveTraceCoverage(traceCoverageInput{
			Backend:     backend,
			Fanotify:    fanotifyOutcome{State: fanotifyActive},
			Diagnostics: TraceDiagnostics{FanotifyPgidLeaderUnbound: 3},
		})
		if g := gapKinds(c)[GapFanotifyPgidLeaderUnbound]; c.Complete || g.Count != 3 {
			t.Fatalf("%s: want %s 3, complete=false; got %+v", backend, GapFanotifyPgidLeaderUnbound, c)
		}
	}
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:  TraceBackendEBPF,
		Fanotify: fanotifyOutcome{State: fanotifyActive},
	})
	if g, ok := gapKinds(c)[GapFanotifyPgidLeaderUnbound]; ok {
		t.Fatalf("no unbound events, yet %+v", g)
	}
}

func TestDeriveTraceCoverage_PtraceIsNeverComplete(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendPtrace,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{PtraceSyscallStopsLost: 2},
	})
	k := gapKinds(c)
	if c.Complete {
		t.Fatal("ptrace has untraced syscalls; coverage must not claim complete")
	}
	if _, ok := k[GapSyscallsUntraced]; !ok {
		t.Errorf("missing %s: %+v", GapSyscallsUntraced, c.Gaps)
	}
	if k[GapSyscallStopsLost].Count != 2 {
		t.Errorf("%s count = %d, want 2", GapSyscallStopsLost, k[GapSyscallStopsLost].Count)
	}
}

func TestDeriveTraceCoverage_UnknownOrEmptyTracerFailsClosed(t *testing.T) {
	for _, b := range []string{"", "dtrace"} {
		c := deriveTraceCoverage(traceCoverageInput{Backend: b, Fanotify: fanotifyOutcome{State: fanotifyActive}})
		if c.Complete {
			t.Errorf("backend %q: coverage claims complete", b)
		}
		if _, ok := gapKinds(c)[GapTracerUnknown]; !ok {
			t.Errorf("backend %q: want %s, got %+v", b, GapTracerUnknown, c.Gaps)
		}
	}
}

func TestDeriveTraceCoverage_Darwin(t *testing.T) {
	// A realistic clean macOS run (numbers from the native probe): still
	// structurally partial, and says why.
	d := &DarwinTraceDiagnostics{
		ExecReports: 4, ForkReports: 2, ObservedChildren: 2,
		ExecDigestBinding: "path-at-collector-open-time",
		NetworkObserved:   true,
	}
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendDarwinSandbox,
		Diagnostics: TraceDiagnostics{Darwin: d},
	})
	k := gapKinds(c)
	if c.Complete {
		t.Fatal("macOS sandbox tracing cannot confirm exec success; must not claim complete")
	}
	for _, want := range []string{GapExecSuccessUnconfirmed, GapExecDigestUnbound, GapFileReadsUnobserved, GapNetworkHostsUnobservable} {
		if _, ok := k[want]; !ok {
			t.Errorf("missing %s: %+v", want, c.Gaps)
		}
	}
	for _, not := range []string{GapNetworkUnobserved, GapProcessesUnproven, GapForkReportsUnmatched, GapFanotifyStateUnknown} {
		if _, ok := k[not]; ok {
			t.Errorf("unexpected %s on a clean run: %+v", not, c.Gaps)
		}
	}

	// Counters become counted gaps.
	d2 := *d
	d2.UnprovenPIDs = 3
	d2.ForkReports = 5
	d2.FileReadsObserved = true
	d2.FileContentScope = "/w"
	c2 := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendDarwinSandbox, Diagnostics: TraceDiagnostics{Darwin: &d2}})
	k2 := gapKinds(c2)
	if k2[GapProcessesUnproven].Count != 3 {
		t.Errorf("processes-unproven = %+v", k2[GapProcessesUnproven])
	}
	if k2[GapForkReportsUnmatched].Count != 3 {
		t.Errorf("fork-reports-unmatched = %+v, want count 3 (5 forks, 2 observed)", k2[GapForkReportsUnmatched])
	}
	if g, ok := k2[GapFileReadsScoped]; !ok || !strings.Contains(g.Detail, "/w") {
		t.Errorf("file-reads-scoped = %+v", g)
	}
	if _, ok := k2[GapFileReadsUnobserved]; ok {
		t.Error("file reads were observed; unobserved gap must not appear")
	}
	if _, ok := k[GapReportsCoalesced]; ok {
		t.Errorf("no report was folded; reports-coalesced must not appear: %+v", c.Gaps)
	}

	// Reports the kernel folded into one line are processes the tree cannot
	// hold (their pid, parent and digest are gone before delivery). Recording
	// the fold count only in diagnostics would let the run read as complete
	// over work it never saw, so the count must reach coverage as a gap.
	d3 := *d
	d3.CoalescedDuplicates = 33
	k3 := gapKinds(deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendDarwinSandbox, Diagnostics: TraceDiagnostics{Darwin: &d3}}))
	if k3[GapReportsCoalesced].Count != 33 {
		t.Errorf("reports-coalesced = %+v, want count 33", k3[GapReportsCoalesced])
	}

	// No darwin block at all: fail closed.
	c3 := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendDarwinSandbox})
	if _, ok := gapKinds(c3)[GapDiagnosticsMissing]; !ok || c3.Complete {
		t.Errorf("missing darwin diagnostics: %+v", c3)
	}
}

// complete=false must be ON THE WIRE: an omitted false reads as absent, and a
// policy written as "deny if complete is false" would pass it.
func TestTraceCoverageCompleteFalseIsSerialized(t *testing.T) {
	b, err := json.Marshal(&TraceCoverage{Tracer: TraceBackendPtrace})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"complete":false`) {
		t.Fatalf("serialized coverage %s lacks complete:false", b)
	}
}

// The summary is what reaches the signed v0.2 body, so coverage must survive
// ToV02 + marshal.
func TestTraceCoverageSurvivesV02Wire(t *testing.T) {
	rc := New(WithCommand([]string{"true"}))
	rc.Summary = &TraceSummary{Coverage: &TraceCoverage{
		Tracer: TraceBackendPtrace,
		Gaps:   []TraceGap{{Kind: GapSyscallsUntraced, Detail: "x"}},
	}}
	b, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Summary struct {
			Coverage *TraceCoverage `json:"coverage"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(b, &body); err != nil {
		t.Fatal(err)
	}
	if body.Summary.Coverage == nil || body.Summary.Coverage.Tracer != TraceBackendPtrace ||
		len(body.Summary.Coverage.Gaps) != 1 || body.Summary.Coverage.Complete {
		t.Fatalf("coverage did not survive the wire: %s", b)
	}
}

// TestDeriveTraceCoverage_UserspaceRejectionsAreAGap: an event the kernel
// emitted and userspace discarded is evidence the trace does not contain, so
// coverage cannot stay complete (Codex review of #12785).
func TestDeriveTraceCoverage_UserspaceRejectionsAreAGap(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EventsRejectedByUserspace: 3, ExecsRejectedByUserspace: 1},
	})
	if c.Complete {
		t.Fatal("coverage is complete although 3 events were discarded")
	}
	var got *TraceGap
	for i := range c.Gaps {
		if c.Gaps[i].Kind == GapEventsRejected {
			got = &c.Gaps[i]
		}
	}
	if got == nil || got.Count != 3 {
		t.Fatalf("gap %s = %+v, want count 3", GapEventsRejected, got)
	}
	clean := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive}})
	if _, ok := gapKinds(clean)[GapEventsRejected]; ok {
		t.Fatalf("no rejections must not report %s: %+v", GapEventsRejected, clean.Gaps)
	}
}

// TestDeriveTraceCoverage_EBPFGroupOnlyProcessesAreAGap: processes the kernel
// admitted by pid-number heuristics alone are in the trace, but their descent
// from the build is not proven, so coverage says so; their unproven events
// alone (no process count) do not invent a gap.
func TestDeriveTraceCoverage_EBPFGroupOnlyProcessesAreAGap(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, EventsAdmittedUnproven: 40, ProcessesGroupOnly: 2},
	})
	if c.Complete {
		t.Fatal("coverage is complete although 2 processes were admitted without proven descent")
	}
	var got *TraceGap
	for i := range c.Gaps {
		if c.Gaps[i].Kind == GapProcessesGroupOnly {
			got = &c.Gaps[i]
		}
	}
	if got == nil || got.Count != 2 || !strings.Contains(got.Detail, "in the trace and flagged") {
		t.Fatalf("gap %s = %+v, want count 2 saying the events are in the trace", GapProcessesGroupOnly, got)
	}
	if _, ok := gapKinds(c)[GapEventsRejected]; ok {
		t.Fatalf("admitted events must not report %s: %+v", GapEventsRejected, c.Gaps)
	}
}

// An eBPF run missing a write-path hook judged written files by name (no
// product dropped), which is weaker evidence than the file each write
// reached: coverage says so, names the missing hooks, and is not complete.
func TestDeriveTraceCoverage_MissingWriteHookIsAGap(t *testing.T) {
	missing := []string{"fexit_vfs_writev", "fexit_do_splice"}
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:  TraceBackendEBPF,
		Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{
			EBPFSendHookAttached:  true,
			EBPFWriteHooksMissing: missing,
		},
	})
	if c.Complete {
		t.Fatalf("coverage with write hooks missing reads complete: %+v", c)
	}
	g, ok := gapKinds(c)[GapWriteHooksMissing]
	if !ok {
		t.Fatalf("no %s gap: %+v", GapWriteHooksMissing, c.Gaps)
	}
	if g.Count != uint64(len(missing)) {
		t.Errorf("gap count = %d, want %d", g.Count, len(missing))
	}
	for _, h := range missing {
		if !strings.Contains(g.Detail, h) {
			t.Errorf("gap detail does not name %s: %q", h, g.Detail)
		}
	}

	// Every hook attached: no such gap.
	full := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpenWitnessAttached: true},
	})
	if _, ok := gapKinds(full)[GapWriteHooksMissing]; ok {
		t.Errorf("gap reported with every write hook attached: %+v", full.Gaps)
	}
}

// Events read before the build's process group was known whose sender could
// not be placed in or out of cilock's tree are a named gap; close-writes the
// kernel delivered with no fd are fanotify events lost (#15892).
func TestDeriveTraceCoverage_PreStartUndecidedAndFdlessCloseWritesAreGaps(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:  TraceBackendEBPF,
		Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{
			FanotifyPreStartUndecided: 2,
			FanotifyCloseWritesNoFd:   3,
		},
	})
	k := gapKinds(c)
	if k[GapFanotifyPreStart].Count != 2 {
		t.Errorf("%s count = %d, want 2 (gaps %+v)", GapFanotifyPreStart, k[GapFanotifyPreStart].Count, c.Gaps)
	}
	if k[GapFanotifyEventsLost].Count != 3 {
		t.Errorf("%s count = %d, want 3 (gaps %+v)", GapFanotifyEventsLost, k[GapFanotifyEventsLost].Count, c.Gaps)
	}
	clean := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{FanotifyPreStartEvents: 5}})
	if _, ok := gapKinds(clean)[GapFanotifyPreStart]; ok {
		t.Error("pre-start events that were all placed are not a gap")
	}
}

// A product proven only by the identity of the file the trace saw written is
// not proven against a writer outside the trace: an append, truncate,
// shared-mapping store or hardlink alias after the build's last write keeps
// dev, ino and generation. Both backends bind products this way, so both
// report it, and it breaks the products dimension (H10) alone.
func TestDeriveTraceCoverage_IdentityOnlyProductsAreOutsiderUnguarded(t *testing.T) {
	for _, backend := range []string{TraceBackendEBPF, TraceBackendPtrace} {
		for _, n := range []uint64{3, 0} {
			d := TraceDiagnostics{ProductsIdentityOnly: n, EBPFSendHookAttached: true}
			c := deriveTraceCoverage(traceCoverageInput{Backend: backend, Diagnostics: d, Fanotify: fanotifyOutcome{State: fanotifyActive}})
			g, ok := gapKinds(c)[GapProductsOutsiderUnguarded]
			if n == 0 {
				if ok {
					t.Fatalf("%s: a gap with no identity-only product: %+v", backend, g)
				}
				continue
			}
			if !ok || g.Count != n {
				t.Fatalf("%s: want %s with count %d, got %+v", backend, GapProductsOutsiderUnguarded, n, c.Gaps)
			}
			if c.Dimensions.Products.Complete {
				t.Fatalf("%s: the products dimension is complete beside %s", backend, GapProductsOutsiderUnguarded)
			}
			if dims := gapDimensionTable[GapProductsOutsiderUnguarded].dims; len(dims) != 1 || dims[0] != DimensionProducts {
				t.Fatalf("%s maps to %v, want products only (it gates H10, never the files)", GapProductsOutsiderUnguarded, dims)
			}
		}
	}
}

// observedReceipts is the writers capture of an eBPF run whose receive hook
// ran on every receipt and counted none, and whose mm_access hook ran on
// every cross-process memory access and counted none: no files-received and
// no memory-cross-process gap.
func observedReceipts() *CaptureDiagnostics {
	return &CaptureDiagnostics{Writers: &WritersDiagnostics{ReceiptsObserved: true, MemoryAccessObserved: true}}
}
