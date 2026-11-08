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
	"strings"
	"testing"
)

// The events-dropped gap names why its events were lost when the object
// split them (diagnostics ringbufDropsBy), and keeps its count either way.
func TestDeriveTraceCoverage_EventsDroppedNamesItsCauses(t *testing.T) {
	for _, tc := range []struct {
		name string
		by   map[string]uint64
		want string
	}{
		{"split read", map[string]uint64{"stash-full": 1, "ring-open": 3}, "(by cause: ring-open=3, stash-full=1)"},
		{"no split", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := deriveTraceCoverage(traceCoverageInput{
				Backend:     TraceBackendEBPF,
				Diagnostics: TraceDiagnostics{OpenWitnessAttached: true, OpensRecorded: 4, RingbufOpenatDrops: 4, RingbufDropsBy: tc.by},
				Fanotify:    fanotifyOutcome{State: fanotifyActive},
			})
			var g *TraceGap
			for i := range c.Gaps {
				if c.Gaps[i].Kind == GapEventsDropped {
					g = &c.Gaps[i]
				}
			}
			if g == nil || g.Count != 4 {
				t.Fatalf("events-dropped gap %+v, want count 4", g)
			}
			if tc.want != "" && !strings.Contains(g.Detail, tc.want) {
				t.Errorf("detail %q does not name the causes %q", g.Detail, tc.want)
			}
			if tc.want == "" && strings.Contains(g.Detail, "by cause") {
				t.Errorf("detail %q names causes that were not read", g.Detail)
			}
		})
	}
}
