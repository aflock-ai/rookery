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

package commandrun

import (
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"github.com/stretchr/testify/require"
)

// The race events reach the diagnostics only from a healthy ledger that
// classified every race, counted by word.
func TestApplyRaceEventsFillsTheDiagnosticsOnlyFromAHealthyObservedLedger(t *testing.T) {
	events := []ebpf.RaceEvent{
		{Dev: 49, Ino: 907, Gen: 11, Racers: ebpf.RacersBuild},
		{Dev: 49, Ino: 908, Gen: 12, Racers: ebpf.RacersOutside},
		{Dev: 49, Ino: 909, Gen: 13, Racers: ebpf.RacersUnknown},
	}
	d := &WritersDiagnostics{}
	applyRaceEvents(d, ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, Races: events, RaceObserved: true})
	require.True(t, d.RaceEventsObserved)
	require.Len(t, d.RaceEvents, 3)
	require.Equal(t, WriterRaceEvent{Dev: 49, Ino: 907, Gen: 11, Racers: "build"}, d.RaceEvents[0])
	require.Equal(t, [3]uint64{1, 1, 1}, [3]uint64{d.RaceBuild, d.RaceOutside, d.RaceUnknown})

	for name, w := range map[string]ebpf.WritersCapture{
		"the ledger was off":    {Mode: ebpf.WritersModeOff, Races: events, RaceObserved: true},
		"events not observed":   {Mode: ebpf.WritersModeBornLedger, Races: events},
		"no events, unobserved": {Mode: ebpf.WritersModeBornLedger},
	} {
		d := &WritersDiagnostics{}
		applyRaceEvents(d, w)
		require.Empty(t, d.RaceEvents, name)
		require.False(t, d.RaceEventsObserved, name)
	}
}

// The wire names are the ones judge-api's pushpolicy reads
// (racedbuild.go: raceEvents, raceEventsObserved, dev, ino, gen, racers).
func TestRaceEventsWireNames(t *testing.T) {
	b, err := json.Marshal(WritersDiagnostics{Mode: "born-ledger", RaceTaints: 1, RaceEventsObserved: true, RaceBuild: 1,
		RaceEvents: []WriterRaceEvent{{Dev: 49, Ino: 907, Gen: 11, Racers: "build"}}})
	require.NoError(t, err)
	require.JSONEq(t, `{"mode":"born-ledger","raceTaints":1,"raceEventsObserved":true,"raceBuild":1,
		"raceEvents":[{"dev":49,"ino":907,"gen":11,"racers":"build"}]}`, string(b))
}
