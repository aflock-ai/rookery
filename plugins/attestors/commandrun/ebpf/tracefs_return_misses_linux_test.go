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

//go:build linux

package ebpf

import (
	"errors"
	"testing"
)

// The tracefs return probes' kprobe_profile counts are measured misses, and
// --require-zero-drops reads them from Missed. Where kprobe skips also go
// uncounted (before 6.7 on a preempting kernel) the probes are unmeasured as
// well, and the counts that were read still count: one does not hide the
// other.
func TestTracefsReturnMissesStayCountedWhenKprobeSkipsGoUncounted(t *testing.T) {
	for _, c := range []struct {
		name                string
		uncounted           bool
		missed              uint64
		found               int
		err                 error
		wantMissed, wantUnm uint64
	}{
		{"counted, skips counted", false, 7, 3, nil, 7, 0},
		{"counted, skips uncounted", true, 7, 3, nil, 7, 3},
		{"none missed, skips uncounted", true, 0, 3, nil, 0, 3},
		{"unreadable", false, 0, 0, errors.New("tracefs is not mounted"), 0, 3},
		{"unreadable, skips uncounted", true, 0, 0, errors.New("tracefs is not mounted"), 0, 3},
		{"some probes missing from the profile", false, 5, 2, nil, 0, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := ProbeMisses{KprobeSkipsUncounted: c.uncounted}
			addTracefsReturnMisses(&m, 3, func() (uint64, int, error) { return c.missed, c.found, c.err })
			if m.Missed != c.wantMissed || m.ReturnsUnmeasured != c.wantUnm {
				t.Fatalf("Missed %d ReturnsUnmeasured %d, want %d and %d", m.Missed, m.ReturnsUnmeasured, c.wantMissed, c.wantUnm)
			}
		})
	}
}
