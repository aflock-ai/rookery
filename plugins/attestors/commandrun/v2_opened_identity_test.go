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
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// An opened file's digest is of one inode. The wire names it (dev, ino) so a
// policy can join the read to a write of that inode under another name (a hard
// link): the case the digest alone cannot show.
func TestOpenedFileCarriesTheInodeItsDigestIsOf(t *testing.T) {
	const src, other, big, bigDev, zeroDev = "/src/main.go", "/src/util.go", "/src/huge", "/src/bigdev", "/src/zerodev"
	rc := New()
	rc.Processes = []ProcessInfo{{
		ProcessID: 7,
		OpenedFiles: map[string]cryptoutil.DigestSet{
			src:     sha(strings.Repeat("2", 64)),
			other:   sha(strings.Repeat("3", 64)),
			big:     sha(strings.Repeat("4", 64)),
			bigDev:  sha(strings.Repeat("7", 64)),
			zeroDev: sha(strings.Repeat("8", 64)),
		},
		WrittenDigests: map[string]cryptoutil.DigestSet{src: sha(strings.Repeat("6", 64))},
		digestFrom: map[string]fileID{
			src:     {dev: 64769, ino: 282478, gen: 3},
			big:     {dev: 1, ino: 1 << 60}, // no float64 reader holds this
			bigDev:  {dev: 1 << 60, ino: 42},
			zeroDev: {dev: 0, ino: 43}, // "dev":0 would be omitted, so the pair goes
		},
	}}

	body, _, err := marshalTraceV02(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	back, err := decodeTraceBody(body)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]V02FileRef{}
	for _, r := range back.Processes[0].OpenedFiles {
		got[back.Paths[r.PathID]] = r
	}
	// Every opened file is there with its own digest, so the zero checks
	// below are about the identity, not a missing entry.
	opened := FromV02(back).Processes[0].OpenedFiles
	for path, want := range rc.Processes[0].OpenedFiles {
		if _, ok := got[path]; !ok {
			t.Fatalf("%s: no openedFiles entry after the round trip", path)
		}
		if !reflect.DeepEqual(opened[path], want) {
			t.Errorf("%s: digest %v after the round trip, want %v", path, opened[path], want)
		}
	}
	if r := got[src]; r.Dev != 64769 || r.Ino != 282478 {
		t.Errorf("%s: dev %d ino %d, want 64769 282478", src, r.Dev, r.Ino)
	}
	if r := got[other]; r.Dev != 0 || r.Ino != 0 {
		t.Errorf("%s was hashed from no known file: dev %d ino %d, want none", other, r.Dev, r.Ino)
	}
	if r := got[big]; r.Ino != 0 {
		t.Errorf("%s: ino %d is past 2^53 and must be left off, not rounded", big, r.Ino)
	}

	if r := got[big]; r.Dev != 0 {
		t.Errorf("%s: dev %d alone names no file; the pair must be left off together", big, r.Dev)
	}

	if r := got[bigDev]; r.Dev != 0 || r.Ino != 0 {
		t.Errorf("%s: dev past 2^53 must leave the pair off, got dev %d ino %d", bigDev, r.Dev, r.Ino)
	}

	if r := got[zeroDev]; r.Dev != 0 || r.Ino != 0 {
		t.Errorf("%s: a zero dev reads back as absent, so the pair must be left off, got dev %d ino %d", zeroDev, r.Dev, r.Ino)
	}

	// Written files are not opens: they carry no identity here (writes do, in
	// fileOps).
	for _, w := range back.Processes[0].WrittenFiles {
		if w.Dev != 0 || w.Ino != 0 {
			t.Errorf("writtenFiles entry %d carries dev %d ino %d", w.PathID, w.Dev, w.Ino)
		}
	}
	if len(back.Processes[0].WrittenFiles) != 1 {
		t.Fatalf("writtenFiles = %d entries, want the one written", len(back.Processes[0].WrittenFiles))
	}

	// Round trip back to the v0.1 shape keeps the identity.
	if from := FromV02(back).Processes[0].digestFrom[src]; from.dev != 64769 || from.ino != 282478 {
		t.Errorf("digestFrom after round trip = %+v", from)
	}
}

func TestOpenedFileWithoutIdentityKeepsTheOldWire(t *testing.T) {
	rc := New()
	rc.Processes = []ProcessInfo{{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{"/x": sha(strings.Repeat("5", 64))}}}
	raw, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"dev"`) || strings.Contains(string(raw), `"ino"`) {
		t.Errorf("an open with no identity must add no keys: %s", raw)
	}
}

// The published v0.2 schema (Schema()) admits an openedFiles entry carrying
// dev and ino, and only as integers: a consumer validating against it accepts
// what the producer signs.
func TestPublishedSchemaDescribesOpenedFileIdentity(t *testing.T) {
	raw, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("command-run.schema.json", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	compiled, err := c.Compile("command-run.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	rc := New()
	rc.Processes = []ProcessInfo{{
		ProcessID:   7,
		OpenedFiles: map[string]cryptoutil.DigestSet{"/src/main.go": sha(strings.Repeat("2", 64))},
		digestFrom:  map[string]fileID{"/src/main.go": {dev: 64769, ino: 282478}},
	}}
	body, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"dev":64769`) || !strings.Contains(string(body), `"ino":282478`) {
		t.Fatalf("precondition: the predicate carries no identity: %s", body)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if err := compiled.Validate(doc); err != nil {
		t.Fatalf("an identity-bearing predicate does not validate against Schema(): %v", err)
	}
	ref := doc["processes"].([]any)[0].(map[string]any)["openedFiles"].([]any)[0].(map[string]any)
	ref["dev"] = "64769"
	if err := compiled.Validate(doc); err == nil {
		t.Error("Schema() admitted a string dev")
	}
}

// The decoder applies the encoder's rule: an ino with no dev, a dev with no
// ino, or a number past 2^53-1 is no identity.
func TestDecodedOpenedFileIdentityIsAPairOrNothing(t *testing.T) {
	refs := []V02FileRef{
		{PathID: 0, Dev: 64769, Ino: 282478},
		{PathID: 1, Ino: 42},
		{PathID: 2, Dev: 7},
		{PathID: 3, Dev: 1 << 60, Ino: 42},
		{PathID: 4, Dev: 7, Ino: 1 << 60},
		{PathID: 5, Dev: 7, Ino: 8}, {PathID: 5}, // /f twice: whose identity is unknown
	}
	d := v02Deinterner{p: &V02Predicate{Paths: []string{"/a", "/b", "/c", "/d", "/e", "/f"}}}
	got := d.digestFromOf(refs)
	if len(got) != 1 || got["/a"] != (fileID{dev: 64769, ino: 282478}) {
		t.Errorf("digestFromOf = %+v, want only /a", got)
	}
}
