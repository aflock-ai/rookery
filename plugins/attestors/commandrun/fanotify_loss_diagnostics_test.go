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

import "testing"

// A fanotify session that lost events and hashed nothing (its queue
// overflowed from the start, every hash timed out) is the worst case, not the
// idle one. Its loss counters must reach the diagnostics, and so the
// fanotify-events-lost and fanotify-rewrite-window gaps, whether or not
// anything was hashed.
func TestFanotifyLossCountersSurviveAnEmptyHarvest(t *testing.T) {
	r := &CommandRun{
		fanotifyTimeouts:                 1,
		fanotifyQueueOverflows:           2,
		fanotifyDigestsCapHit:            3,
		fanotifyIgnoreMarkRemoveErrors:   4,
		fanotifyUnobservedRewriteWindows: 5,
		fanotifySharedWritesWhileIgnored: 6,
	}
	var d TraceDiagnostics
	r.recordFanotifyDiagnostics(&d)
	got := []uint64{d.FanotifyTimeouts, d.FanotifyQueueOverflows, d.FanotifyDigestsCapHit,
		d.FanotifyIgnoreMarkRemoveErrors, d.FanotifyUnobservedRewriteWindows, d.FanotifySharedWritesWhileIgnored}
	for i, n := range got {
		if n != uint64(i+1) {
			t.Errorf("loss counter %d recorded as %d, want %d: dropped because nothing was hashed", i, n, i+1)
		}
	}
	cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Diagnostics: d, Fanotify: fanotifyOutcome{State: fanotifyActive}})
	kinds := map[string]uint64{}
	for _, g := range cov.Gaps {
		kinds[g.Kind] = g.Count
	}
	if kinds[GapFanotifyEventsLost] != 1+2+3+4 {
		t.Errorf("fanotify-events-lost = %d, want %d", kinds[GapFanotifyEventsLost], 1+2+3+4)
	}
	if kinds[GapFanotifyRewriteWindow] != 5+6 {
		t.Errorf("fanotify-rewrite-window = %d, want %d", kinds[GapFanotifyRewriteWindow], 5+6)
	}
	if d.FanotifyAvailable {
		t.Errorf("fanotifyAvailable set for a session that hashed nothing")
	}
}
