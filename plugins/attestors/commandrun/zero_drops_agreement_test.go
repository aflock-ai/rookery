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

// zeroDropsHardGaps are the coverage gaps for events or opens the trace lost
// outright, the class --require-zero-drops refuses. Whenever the coverage a
// verifier recomputes carries one, the gate must refuse too: a trace the
// gate passes with an events-lost gap in it signs a loss the operator asked
// to be refused.
var zeroDropsHardGaps = map[string]bool{
	GapEventsDropped: true, GapFanotifyEventsLost: true, GapOpensUnrecorded: true,
	GapProbeEventsMissed: true, GapOpenProbeMissed: true, GapSyscallStopsLost: true,
}

func TestZeroDropsGateRefusesEveryHardLossCoverageReports(t *testing.T) {
	rank2 := func(o OpenCaptureDiagnostics) *CaptureDiagnostics { o.Rank = 2; return &CaptureDiagnostics{Open: &o} }
	cases := map[string]TraceDiagnostics{
		"fanotify close-write with no fd":       {FanotifyCloseWritesNoFd: 1},
		"fanotify ignore mark not removed":      {FanotifyIgnoreMarkRemoveErrors: 1},
		"fanotify queue overflow":               {FanotifyQueueOverflows: 1},
		"x32 open count unread":                 {Capture: rank2(OpenCaptureDiagnostics{CountersUnread: "map lookup: EPERM"})},
		"x32 opens unverified":                  {Capture: rank2(OpenCaptureDiagnostics{X32Opens: 2})},
		"ptrace syscall stops lost":             {PtraceSyscallStopsLost: 1},
		"ringbuf openat drops":                  {RingbufOpenatDrops: 1},
		"probe events missed (open family)":     {ProbeEventsMissed: 1, ProbeEventsMissedBy: map[string]uint64{"entry:__x64_sys_openat": 1}},
		"open witness saw an unrecorded open":   {OpenWitnessUnrecorded: 1, OpenWitnessAttached: true},
		"no recorded open, fanotify hashed one": {FanotifyOnlyOpens: 1},
	}
	for name, d := range cases {
		for _, backend := range []string{TraceBackendEBPF, TraceBackendPtrace} {
			t.Run(name+"/"+backend, func(t *testing.T) {
				cov := deriveTraceCoverage(traceCoverageInput{Backend: backend, Diagnostics: d, Fanotify: fanotifyOutcome{State: fanotifyActive}})
				var hard []string
				for _, g := range cov.Gaps {
					if zeroDropsHardGaps[g.Kind] {
						hard = append(hard, g.Kind)
					}
				}
				if len(hard) == 0 {
					return // this backend's coverage counts no loss here
				}
				r := &CommandRun{Summary: &TraceSummary{Diagnostics: d}, resolvedTraceBackend: backend}
				if err := r.zeroDropsGate(); err == nil {
					t.Errorf("coverage reports %v but --require-zero-drops passes", hard)
				}
			})
		}
	}
}

// The gate refuses on lost ptrace syscall stops; the error it returns must
// say so, or the operator reads a refusal whose every counter is zero.
func TestZeroDropsErrorNamesSyscallStopsLost(t *testing.T) {
	r := &CommandRun{Summary: &TraceSummary{Diagnostics: TraceDiagnostics{PtraceSyscallStopsLost: 3}}}
	err := r.zeroDropsGate()
	var zde *ZeroDropsError
	if !errors.As(err, &zde) {
		t.Fatalf("want a ZeroDropsError, got %v", err)
	}
	if !strings.Contains(err.Error(), "=3") {
		t.Errorf("refusal for 3 lost syscall stops names no non-zero counter: %q", err.Error())
	}
}
