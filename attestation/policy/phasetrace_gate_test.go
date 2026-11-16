// jade:ring local
// Copyright 2026 TestifySec, Inc.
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

//go:build !js

package policy

import (
	"regexp"
	"strconv"
	"testing"

	"github.com/aflock-ai/rookery/attestation/internal/phasetrace"
	"github.com/stretchr/testify/require"
)

// The phase trace is a measurement aid: with CILOCK_PAGEFAULT_DEBUG=phases the
// gate and the push-side hydratedCollection print memory lines, and the verdict,
// the refusals and the hydrated document are the same as with it unset, which
// writes nothing.
func TestPhaseTraceChangesNothingButStderr(t *testing.T) {
	good, gd := companionFor("/usr/bin/cc", "/etc/hostname")
	bodies := map[string][]byte{gd: good}
	cvr, keyID := tgLazyCollection(t, []string{gd}, false)

	run := func(enabled bool) (tgOutcome, string) {
		lines, restore := phasetrace.Capture(enabled)
		defer restore()
		pass, results, err := verifyTraceCollection(cvr, keyID, fakeTraceType, WithTraceLookup(func(d string) ([]byte, bool) {
			b, ok := bodies[d]
			return b, ok
		}))
		o := tgOutcome{Pass: pass}
		if err != nil {
			o.Err = err.Error()
		}
		for _, r := range results["build"].Rejected {
			o.Rejected = append(o.Rejected, r.Reason.Error())
		}
		o.Passed = len(results["build"].Passed)
		if o.Passed > 0 {
			c, err := results["build"].Passed[0].hydratedCollection()
			require.NoError(t, err)
			tgDescribeCollection(&o, c)
		}
		return o, lines()
	}

	off, offLines := run(false)
	on, onLines := run(true)
	require.Equal(t, off, on, "phase lines changed the verdict, refusals or hydrated document")
	require.Equal(t, 1, off.Passed, "the fixture must pass so the push-side hydration runs")
	require.Empty(t, offLines, "phase lines were printed with the switch unset")
	// Every hydration of a collection is numbered; the trace is how a second
	// hydration of the same collection shows. The fixture hydrates "build" more
	// than once between the gate and the push-side reader, so the test pins that
	// the numbering is consecutive and the push-side reader is the last one.
	ns := regexp.MustCompile(`begin hydrate collection .*\(hydration #(\d+) of this name\)`).FindAllStringSubmatch(onLines, -1)
	require.GreaterOrEqual(t, len(ns), 2, "the gate and hydratedCollection each hydrate:\n%s", onLines)
	prev := 0
	for i, m := range ns {
		n, _ := strconv.Atoi(m[1])
		if i > 0 {
			require.Equal(t, prev+1, n, "hydrations are numbered consecutively")
		}
		prev = n
	}
	require.Contains(t, onLines, "end hydrate collection")
	require.Contains(t, onLines, "liveAfterGC=")
}
