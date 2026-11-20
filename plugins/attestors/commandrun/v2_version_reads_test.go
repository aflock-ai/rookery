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
	"reflect"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// versionReads is additive on command-run/v0.2 (V02PredicateType's note, and
// docs/design/planned/ebpf-unhashed-open-identity.md, step 2): a process that
// read two versions of one path keeps the final one in openedFiles and the
// other, with its own digest and identity, in versionReads. Both round-trip.
func TestVersionReadsRoundTripThroughV02(t *testing.T) {
	const aout = "/tmp/go-build1/b001/exe/a.out"
	rc := New()
	rc.Processes = []ProcessInfo{{
		ProcessID:    7,
		OpenedFiles:  map[string]cryptoutil.DigestSet{aout: sha(strings.Repeat("2", 64))},
		VersionReads: []VersionRead{{Path: aout, Digest: sha(hex64), Dev: 64769, Ino: 282478, Gen: 3, OpenNs: 1200}},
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
	if !reflect.DeepEqual(got.VersionReads, rc.Processes[0].VersionReads) {
		t.Errorf("VersionReads = %+v, want %+v", got.VersionReads, rc.Processes[0].VersionReads)
	}
	if !reflect.DeepEqual(got.OpenedFiles[aout], sha(strings.Repeat("2", 64))) {
		t.Errorf("openedFiles[a.out] = %v", got.OpenedFiles[aout])
	}
}

func TestV02WithoutVersionReadsEmitsNoKey(t *testing.T) {
	rc := New()
	rc.Processes = []ProcessInfo{{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{"/x": sha(strings.Repeat("3", 64))}}}
	raw, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	if _, ok := generic["processes"].([]any)[0].(map[string]any)["versionReads"]; ok {
		t.Error("a process with no version reads emitted versionReads")
	}
}

// A versionReads entry names its path and digest by id, and a missing, null,
// fractional or negative id is refused at decode, never read as 0: entry 0 is
// some other path's and some other digest's (Codex on #21012).
func TestV02VersionReadRefusesAMissingOrInvalidID(t *testing.T) {
	for name, entry := range map[string]string{
		"no pathId":         `{"digestId":0}`,
		"no digestId":       `{"pathId":0}`,
		"null pathId":       `{"pathId":null,"digestId":0}`,
		"null digestId":     `{"pathId":0,"digestId":null}`,
		"negative pathId":   `{"pathId":-1,"digestId":0}`,
		"negative digestId": `{"pathId":0,"digestId":-1}`,
		"fractional id":     `{"pathId":0.5,"digestId":0}`,
		"a null dev":        `{"pathId":0,"digestId":0,"dev":null}`,
		"a string id":       `{"pathId":"0","digestId":0}`,
		// encoding/json folds case; the second spelling must not win.
		"a case-folded duplicate": `{"pathId":0,"PathId":3,"digestId":0}`,
		"a case-folded key alone": `{"PathID":0,"digestId":0}`,
		"an unknown key":          `{"pathId":0,"digestId":0,"seq":1}`,
		"a negative dev":          `{"pathId":0,"digestId":0,"dev":-1}`,
		"two digestIds":           `{"pathId":0,"digestId":0,"digestId":1}`,
		// An id is an int index: past 31 bits it would wrap on a 32-bit int
		// to another entry (Codex on #21012).
		"a pathId past 31 bits":   `{"pathId":2147483648,"digestId":0}`,
		"a digestId past 31 bits": `{"pathId":0,"digestId":4294967296}`,
		"two pathIds":             `{"pathId":1,"pathId":0,"digestId":0}`,
		"a gen past 32 bits":      `{"pathId":0,"digestId":0,"gen":4294967296}`,
		"an ino past 2^53":        `{"pathId":0,"digestId":0,"ino":9007199254740992}`,
	} {
		var v V02VersionRead
		if err := json.Unmarshal([]byte(entry), &v); err == nil {
			t.Errorf("%s: decoded as %+v", name, v)
		}
	}
	var ok V02VersionRead
	if err := json.Unmarshal([]byte(`{"pathId":0,"digestId":0,"dev":1,"ino":2,"gen":3,"openNs":4}`), &ok); err != nil || ok.Ino != 2 {
		t.Fatalf("a valid entry: %+v, %v", ok, err)
	}
	// The bounds and whole-number forms both readers share (pushpolicy
	// TestVersionReadsAreReadStrictly, TestVersionReadsTakeWholeNumbersAsRookeryDoes).
	for _, entry := range []string{`{"pathId":0,"digestId":0,"gen":4294967295}`, `{"pathId":0,"digestId":0,"ino":9007199254740991}`,
		`{"pathId":1.0,"digestId":0}`, `{"pathId":0,"digestId":1e0,"dev":1.0}`, `{"pathId":2147483647,"digestId":2147483647}`} {
		var v V02VersionRead
		if err := json.Unmarshal([]byte(entry), &v); err != nil {
			t.Errorf("%s: %v", entry, err)
		}
	}
}

// A versionReads entry naming a path or digest outside the body's tables is
// refused by every decoder, never exposed as a read with no path or no digest
// (Codex on #21012).
func TestDecodersRefuseAnOutOfRangeVersionRead(t *testing.T) {
	for name, entry := range map[string]string{
		"path off the table":   `{"pathId":5,"digestId":0}`,
		"digest off the table": `{"pathId":0,"digestId":9}`,
		"digest at the length": `{"pathId":0,"digestId":1}`,
	} {
		body := `{"paths":["/a"],"digests":[{"digests":{"sha256":"1111111111111111111111111111111111111111111111111111111111111111"}}],"processes":[{"processid":1,"versionReads":[` + entry + `]}]}`
		if err := New().UnmarshalJSON([]byte(body)); err == nil {
			t.Errorf("%s: CommandRun decoded it", name)
		}
		if _, err := decodeTraceBody([]byte(`{"_meta":{"version":"v0.2"},` + body[1:])); err == nil {
			t.Errorf("%s: the companion decoded", name)
		}
	}
}

// Every entry the encoder writes, the decoder reads back: an identity past
// 2^53-1, which the decoder refuses, is written as unknown (Codex on #21012).
func TestVersionReadsEncodeOnlyWhatDecodes(t *testing.T) {
	rc := New()
	rc.Processes = []ProcessInfo{{ProcessID: 1, VersionReads: []VersionRead{
		{Path: "/a", Digest: sha(hex64), Dev: 1 << 53, Ino: 1<<53 - 1, OpenNs: 1 << 60},
	}}}
	raw, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	var back V02Predicate
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("the encoder wrote an entry the decoder refuses: %v", err)
	}
	got := FromV02(&back).Processes[0].VersionReads[0]
	if got.Dev != 0 || got.Ino != 1<<53-1 || got.OpenNs != 0 {
		t.Fatalf("got %+v: past the bound reads as unknown, at it as itself", got)
	}
}

// A process naming versionReads twice, by any spelling Go's decoder folds to
// the field, would keep only the last list: the second, empty, would erase
// the reads of the first. The process record is refused (Codex on #21012).
func TestABodyWhoseProcessRepeatsAFieldIsRefused(t *testing.T) {
	for name, proc := range map[string]string{
		"versionReads twice":   `{"processid":1,"versionReads":[{"pathId":0,"digestId":0}],"versionReads":[]}`,
		"a case-folded second": `{"processid":1,"versionReads":[{"pathId":0,"digestId":0}],"VersionReads":[]}`,
		"an escaped second":    `{"processid":1,"versionReads":[{"pathId":0,"digestId":0}],"version\u0052eads":[]}`,
		"openedFiles twice":    `{"processid":1,"openedFiles":[{"pathId":0,"digestId":0}],"openedFiles":[]}`,
	} {
		raw := `{"paths":["/a"],"digests":[{"digests":{"sha256":"1111111111111111111111111111111111111111111111111111111111111111"}}],"processes":[` + proc + `]}`
		rc := New()
		if err := rc.UnmarshalJSON([]byte(raw)); err == nil {
			t.Errorf("%s: decoded as %+v", name, rc.Processes)
		}
		if _, err := decodeTraceBody([]byte(`{"_meta":{"version":"v0.2"},"paths":["/a"],"digests":[{"digests":{"sha256":"1111111111111111111111111111111111111111111111111111111111111111"}}],"processes":[` + proc + `]}`)); err == nil {
			t.Errorf("%s: the companion decoded", name)
		}
	}
	// A second top-level table would replace the first.
	if err := New().UnmarshalJSON([]byte(`{"paths":["/a"],"digests":[{"digests":{"sha256":"1111111111111111111111111111111111111111111111111111111111111111"}}],"processes":[{"processid":1,"versionReads":[{"pathId":0,"digestId":0}]}],"processes":[]}`)); err == nil {
		t.Error("processes twice: decoded")
	}
	if err := keysOnce([]byte(`{"a":{"x":1},"b":{"x":2},"c":[{"x":1},{"x":2}]}`)); err != nil {
		t.Errorf("one key in separate objects was refused: %v", err)
	}
	rc := New()
	if err := rc.UnmarshalJSON([]byte(`{"paths":["/a"],"digests":[{"digests":{"sha256":"1111111111111111111111111111111111111111111111111111111111111111"}}],"processes":[{"processid":1,"versionReads":[{"pathId":0,"digestId":0}]}]}`)); err != nil || len(rc.Processes[0].VersionReads) != 1 {
		t.Fatalf("a single field: %+v, %v", rc.Processes, err)
	}
}

// The conversion every decoder passes through refuses an unresolved
// reference, and a digest entry with no sha256 value is no digest (Codex on
// #21012).
func TestFromV02RefusesAnUnresolvedVersionRead(t *testing.T) {
	for name, p := range map[string]*V02Predicate{
		"digest at the length": {Paths: []string{"/a"}, Digests: []V02DigestEntry{{Digests: map[string]string{"sha256": hex64}}},
			Processes: []V02Process{{ProcessID: 1, VersionReads: []V02VersionRead{{PathID: 0, DigestID: 1}}}}},
		"an empty sha256": {Paths: []string{"/a"}, Digests: []V02DigestEntry{{Digests: map[string]string{"sha256": ""}}},
			Processes: []V02Process{{ProcessID: 1, VersionReads: []V02VersionRead{{PathID: 0, DigestID: 0}}}}},
		"a short sha256": {Paths: []string{"/a"}, Digests: []V02DigestEntry{{Digests: map[string]string{"sha256": "11"}}},
			Processes: []V02Process{{ProcessID: 1, VersionReads: []V02VersionRead{{PathID: 0, DigestID: 0}}}}},
		"a non-hex sha256": {Paths: []string{"/a"}, Digests: []V02DigestEntry{{Digests: map[string]string{"sha256": strings.Repeat("z", 64)}}},
			Processes: []V02Process{{ProcessID: 1, VersionReads: []V02VersionRead{{PathID: 0, DigestID: 0}}}}},
		"a negative pathId": {Paths: []string{"/a"}, Digests: []V02DigestEntry{{Digests: map[string]string{"sha256": hex64}}},
			Processes: []V02Process{{ProcessID: 1, VersionReads: []V02VersionRead{{PathID: -1, DigestID: 0}}}}},
		"a negative digestId": {Paths: []string{"/a"}, Digests: []V02DigestEntry{{Digests: map[string]string{"sha256": hex64}}},
			Processes: []V02Process{{ProcessID: 1, VersionReads: []V02VersionRead{{PathID: 0, DigestID: -1}}}}},
	} {
		if rc := FromV02(p); rc != nil {
			t.Errorf("%s: converted to %+v", name, rc.Processes)
		}
	}
	body := `{"paths":["/a"],"digests":[{"digests":{"sha256":""}}],"processes":[{"processid":1,"versionReads":[{"pathId":0,"digestId":0}]}]}`
	if err := New().UnmarshalJSON([]byte(body)); err == nil {
		t.Error("an empty sha256 decoded")
	}
}

// versionReads is spelled exactly, as pushpolicy reads it: Go's decoder would
// take "VersionReads" alone, pushpolicy refuses it (Codex on #21012).
func TestVersionReadsMustBeSpelledExactly(t *testing.T) {
	for _, key := range []string{"VersionReads", "versionreads", "versionReadſ"} {
		body := `{"paths":["/a"],"digests":[{"digests":{"sha256":"1111111111111111111111111111111111111111111111111111111111111111"}}],"processes":[{"processid":1,"` + key + `":[{"pathId":0,"digestId":0}]}]}`
		if err := New().UnmarshalJSON([]byte(body)); err == nil {
			t.Errorf("%q decoded", key)
		}
	}
}
