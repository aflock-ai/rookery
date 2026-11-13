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
	"testing"
)

// The order and identity fields are additive and optional on command-run/v0.2
// (V02PredicateType's note): they round-trip when present, and a body without
// them reads as before.
func TestOrderEvidenceRoundTripsThroughV02(t *testing.T) {
	rc := New()
	rc.Processes = []ProcessInfo{{
		ProcessID:  1,
		ReadEvents: []ReadEvent{{Seq: 4, Path: "/a/b", Dev: 8, Ino: 99, Dir: true}, {Seq: 6, Path: "/a/c", Dev: 8, Ino: 100}},
		DirCreates: []DirCreate{{Seq: 2, Path: "/a/b", Dev: 8, Ino: 99}},
		FileOps: &FileActivity{Writes: []FileWrite{
			{Path: "/a/c", Seq: 3, Replaces: true, Dev: 8, Ino: 100, dev: 8, ino: 100},
		}},
	}}
	raw, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	var back V02Predicate
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	got := FromV02(&back).Processes[0]
	if len(got.ReadEvents) != 2 || got.ReadEvents[0] != rc.Processes[0].ReadEvents[0] || got.ReadEvents[1] != rc.Processes[0].ReadEvents[1] {
		t.Errorf("ReadEvents = %+v", got.ReadEvents)
	}
	if len(got.DirCreates) != 1 || got.DirCreates[0] != rc.Processes[0].DirCreates[0] {
		t.Errorf("DirCreates = %+v", got.DirCreates)
	}
	w := got.FileOps.Writes[0]
	if w.Seq != 3 || !w.Replaces || w.Dev != 8 || w.Ino != 100 {
		t.Errorf("write = %+v", w)
	}
}

func TestV02WithoutOrderEvidenceDecodesAndEmitsNothingNew(t *testing.T) {
	rc := New()
	rc.Processes = []ProcessInfo{{ProcessID: 1, FileOps: &FileActivity{Writes: []FileWrite{{Path: "/x", Bytes: 3}}}}}
	raw, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	proc := generic["processes"].([]any)[0].(map[string]any)
	for _, k := range []string{"readEvents", "dirCreates"} {
		if _, ok := proc[k]; ok {
			t.Errorf("a trace without order evidence emitted %q", k)
		}
	}
	w := proc["fileOps"].(map[string]any)["writes"].([]any)[0].(map[string]any)
	for _, k := range []string{"seq", "replaces", "dev", "ino"} {
		if _, ok := w[k]; ok {
			t.Errorf("a write without order evidence emitted %q", k)
		}
	}
	var back V02Predicate
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if got := FromV02(&back).Processes[0]; got.ReadEvents != nil || got.DirCreates != nil || got.FileOps.Writes[0].Seq != 0 {
		t.Errorf("decoded %+v", got)
	}
}
