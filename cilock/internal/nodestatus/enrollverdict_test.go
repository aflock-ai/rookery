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

// jade:ring local

package nodestatus

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// enrolledFacts is what cilock node status reads on an enrolled Windows node.
func enrolledFacts() []Fact {
	return []Fact{
		describe(IDTPM, StatePresent, []Item{{"device", "tbs"}}),
		describe(IDEK, StateRead, []Item{{keySHA256, "ee11"}, {KeyEKType, "rsa-2048"}}),
		describe(IDNodeKey, StateLoaded, []Item{{keySHA256, "kk22"}}),
		describe(IDRegistration, StateRecorded, []Item{{itemGitoid, "gitoid:blob:sha256:aa"}}),
	}
}

// Every state the four facts can take moves the verdict off "Enrolled", and
// no fact set ever reads "Ready to launch": a Windows node launches nothing.
func TestEnrollVerdict(t *testing.T) {
	if got := EnrollVerdict(enrolledFacts()); !strings.HasPrefix(got, "Enrolled:") || !strings.Contains(got, "no ALPS 2 level") {
		t.Fatalf("enrolled node: %q", got)
	}
	states := map[string][]string{
		IDTPM:          {StateAbsent, StateUnknown},
		IDEK:           {StateUnknown},
		IDNodeKey:      {StateAbsent, StateLoadFailed, StateUnknown},
		IDRegistration: {StateAbsent, StateIncomplete, StateUnknown},
	}
	for i, f := range enrolledFacts() {
		for _, st := range states[f.ID] {
			facts := enrolledFacts()
			facts[i].State = st
			got := EnrollVerdict(facts)
			want := "Not enrolled: 1 part"
			switch {
			case f.ID == IDTPM && st == StateAbsent:
				want = "No TPM 2.0 is reachable through TBS"
			case st == StateUnknown:
				want = "Not known: 1 part(s)"
			}
			if !strings.HasPrefix(got, want) || strings.Contains(got, "Ready") {
				t.Errorf("%s %s: %q, want prefix %q", f.ID, st, got, want)
			}
		}
	}
	none := enrolledFacts()
	none[2].State, none[3].State = StateAbsent, StateAbsent
	if got := EnrollVerdict(none); !strings.HasPrefix(got, "Not enrolled: 2 parts") {
		t.Errorf("unenrolled node: %q", got)
	}
}

// WriteHumanAs names the reader and ends with the caller's verdict; WriteHuman
// keeps the uid form and the launcher's verdict.
func TestWriteHumanAs(t *testing.T) {
	at := time.Date(2026, 12, 16, 1, 2, 3, 0, time.UTC)
	var b bytes.Buffer
	if err := WriteHumanAs(&b, enrolledFacts(), at, `HOST\builder`, "LAST LINE"); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasPrefix(out, "cilock node status   (read 2026-12-16 01:02:03 UTC as HOST\\builder; 0 facts unknown)\n") ||
		!strings.HasSuffix(out, "\nLAST LINE\n") || !strings.Contains(out, "ek sha256") {
		t.Fatalf("got:\n%s", out)
	}
	b.Reset()
	if err := WriteHuman(&b, enrolledFacts(), at, 7); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); !strings.Contains(out, " as uid 7; ") || !strings.Contains(out, "Ready to launch.") {
		t.Fatalf("got:\n%s", out)
	}
}
